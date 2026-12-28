# 移植说明：`magpie-ashna`（Node.js）→ Agent2API WASM 插件（Rust）

本文记录原项目 [`anton1615/magpie-ashna`](https://github.com/anton1615/magpie-ashna) 各模块与 Agent2API 宿主契约之间的映射，以及有意的行为修正与设计取舍。上游协议细节以原项目 `PROTOCOL.md` 与源码为准；Agent2API 侧契约以 **Agent2API v3.7.7**（commit `ea45a84`）服务端源码为准（官方 `provider-plugins.md` 骨架示例中的部分返回形状已过时，本实现未照搬过时写法）。

## 一、运行时与包形态

| 维度 | 原 `magpie-ashna` | 本移植 |
| --- | --- | --- |
| 运行环境 | Node.js `.mjs`（magpie `server(input, passed)` hooks 与 `fetch` loader） | Rust `cdylib`，编译为 `wasm32-unknown-unknown`（无 WASI，import 仅 `agent2api.call` / `agent2api.read`） |
| 包形态 | `package.json` + JS 源码 | `pack.json` + `wasm.json` + `ashna.wasm` + `assets/logo.svg` + `licenses/MIT.txt` 打成标准 ZIP |
| SDK | 无（直接操作 OpenAI / Ashna HTTP） | `agent2api-wasm-sdk`（git rev `5f4daaf81afe335fd138f764ecd3381ee8e5e04b`，beta 分支） |
| ABI 入口 | `export default { id: "ashna", server }` | `sdk::export_provider!(handle)` 导出 `a2a_abi_version`、`a2a_message_limit`（128 MiB）、`a2a_alloc`、`a2a_call` |

## 二、原 hooks 到 Agent2API RPC 方法的映射

| 原 magpie 钩子 / 模块 | Agent2API 方法 | 实现要点 |
| --- | --- | --- |
| `server().config`（预置 `ashna` 默认模型） | `init` / `provider.info` 中的 `default_models` | 内置 `ashna-x1` 兜底（含 `toolEmulation`），标记 `meta.remote: false` 不被当作远程目录落库 |
| `auth.methods`（`type: "api"`，prompt key `cookie`） | `admin.action` `action == "auth.methods"` + `provider.info.login_methods` | **v3.7.x 面板「添加账号」弹窗实际读取 `/api/session/login/methods`**，该接口对 WASM 调 `admin.action auth.methods` 并要求 `LoginMethodsMetadata`（`{methods:[{methodIndex:0,type:"api",browserMode:"none",prompts:[{key:"cookie",type:"text",secret:true,...}]}]}`；`LoginPromptType` 只有 `text`/`select`，不能用 `"password"`）。保留 `provider.info.login_methods` 作为静态声明。SDK `abi.rs` 会自动套 `prepare_methods`，本实现不被其文件导入分支改写 |
| `auth.authorize`（`cookieValue` 提取 + `/api/auth/session` 校验，`null` 重试一次） | `account.normalize` | 兼容 `source.kind == "manual"`（`payload` 字符串、`payload.inputs.cookie`、`{methodIndex:0, inputs:{...}}`）与 `file_text`（`content`）；单字符串兜底**仅限 `inputs` 内部**（防止把 payload 顶层的 `provider: "ashna"` 误作 Cookie），凭证字段格式非法直接返回 400。在线校验后对瞬时网络错误重试一次、`200 null` 间隔 300ms 重试一次，通过后保存 `secret.cookie`（优先取响应 `Set-Cookie` 里的新 JWE）、`userId`、`expiresAt`（解析 `expires` ISO8601）、`lastRefreshAt`。`identity = "ashna-user-<sha256(userId)前24位>"`，同一用户换 Cookie 仍命中同一身份去重 |
| 宿主公开视图 | `account.view` | 返回 `name`/`uid`/`tokenTail`(≤6字符)/`expiresAt`/`hasCookie`/`canRefresh`/`plan:"Free"`，严格遵守宿主 `public_view::validate`（不含完整 Cookie 值） |
| `auth.refresh`（读 `/api/auth/session` 取 `rotatedCookie`） | `token.refresh` / `token.expiring` / `token.ensure` | 三者均返回纯字符串 Cookie（宿主 `rpc.rs` 对 `token.ensure`/`token.refresh` 检查 `value.as_str()`）。`token.expiring` 返回 bool。`token.refresh` 在账号锁内读会话、校验 `userId` 与原账号一致，用 `account.update`（`expect` 原 secret、`secret` 新值、`public` 新视图）CAS 写回，推进 `updatedAt` 使宿主 `credential_stamp` 指纹前进；CAS 冲突返回库中最新 Cookie。`token.ensure` 在未达 7 天滑窗间隔时不发网络请求直接返回 Cookie（因为 `ensure_access_token` 在每次对话前都会被宿主调用），临期才触发续期，非确认失效的抖动回退旧 Cookie |
| `auth.usage`（原项目误报 `plan:"Free", windows:[]`） | `usage.query` | 原 magpie 误以为免费套餐没有额度读数，实测 Ashna 真实余额接口是 `GET https://app.ashna.ai/api/user-active-plan`（`/api/auth/session` 与 `/api/plan-foundation-models` 均不含余额）：从 `data.userActivePlans` 过滤 `!isQueued` 的生效中额度包，主读数按主币种汇总 `userUsableCreditAmount`（`available`/`balance` + `unit`），并输出每个额度包的 `windows[]`（`remaining`/`limit`/`remainingPercent`/`resetsAt` 毫秒/`view`）与 `subscription.planName`。免费套餐实测为每月 `$0.75` 额度。`capabilities.usage` 与 `account_features.usage` 均为 `true`，`default_limiters: []` 避免宿主默认“余额 < 1”规则误跳过 |
| `provider.models`（`accountModels`：目录 ∩ 授权） | `models.list` / `models.refresh` / `models.meta` | 见下节“模型目录与权限” |
| `chat.headers`（`x-ashna-chat-id: input_.sessionID`） | `conversation` 的 `params.session` | Agent2API 宿主通过 `plugin_session_id(client_headers, body)` 自动计算 `session`（支持 `ah-thread-id`、`x-opencode-session`、`x-session-id`、`x-session-affinity`、`prompt_cache_key`、Claude `metadata.user_id` 等），插件读取 `params["session"]` 判断有无会话，无需自定义请求头钩子 |
| 内部 `fetch` 拦截 `/chat/completions` 并回 OpenAI 响应 | `conversation`（恒 `stream: true`） | 插件只输出标准 OpenAI Chat SSE 帧（`sdk::stream_head(200)`、`stream_event`、`stream_bytes("data: [DONE]\n\n")`），非流式由宿主聚合 |

## 三、上游协议保持不变的事实

从原项目 `src/constants.mjs`、`PROTOCOL.md`、`src/fetch.mjs`、`src/images.mjs` 严格保留：

1. **聊天主机**：`POST https://api.ashna.ai/api/chat`（`app.ashna.ai/api/chat` 是坏的 Next.js 壳路由，恒回 `500 {"code":"bad_request:chat"}`）。
2. **认证**：仅靠 `Cookie: ashna-web=<JWE>`，不读 `Authorization`，不需要 `authjs.csrf-token`。
3. **Content-Type**：`text/plain`（不是 `application/json`），正文为 UTF-8 JSON 原始字节（SDK `http::open_raw_timeout` 在 >1 MiB 时自动切换宿主资源通道）。
4. **请求体字段**：`chatId`（24 hex）、`id`（`req-<8hex>`）、`webAccessEnabled`、`advanceModelEnabled:false`、`temporaryChatEnabled:false`、`deepThinkEnabled`、`currentSelectedWebMode:{id:"web",label:"Web"}`、`currentlySelectedBotModel:{id}`、`routePath:"chat"`、`messages:[{id:<24hex>,role:"user",parts}]`。
   - 上游只读**最后一条 `user` 消息**的文本和 `parts`；system/developer 与早期轮次不会被上游单独读取。
   - 模型选择完全由 `currentlySelectedBotModel.id` 决定，因此每个模型的 `id` 与 `upstreamModel` 都设为自己的真实模型 ID（不做共享 `api.id` 导致答非所问）。
5. **图片 `file` part**：`{type:"file",url:<存储公开url，非带Key-Pair-Id的signedUrl>,name,filename,mediaType,providerMetadata:{metadata:{size,isUploaded:true,error:false,progress:100,embeddingProcessed:false,embeddingStatus:"completed",fileKey}}}`。图片 parts 放在 text part **之前**，支持纯图无文字。
6. **上游 SSE**：Vercel AI SDK v5 UI-message 格式：`text-delta.delta`、`finish.finishReason`（`stop`/`length`/`content-filter` → `stop`/`length`/`content_filter`）、`error.errorText`、`data: [DONE]`。忽略 `start`、`start-step`、`text-start`、`text-end`、`finish-step`、`data-*`、`tool-*`、`source-url` 等块。上游不报告 token 用量，插件不伪造 usage。
7. **套餐外模型 403**：套餐外模型在生成前返回 403（`Model is not available for this account.`），Cookie 本身仍然有效。

## 四、模型目录与权限（`catalog.accounts.v1`）

- 声明 `catalog.accounts.v1` 后宿主对每个对话在执行前运行 `catalog::ensure`：按该账号已保存的目录快照匹配 `body.model`（忽略大小写）。
  - 无快照时宿主自动调用一次 `models.refresh(force=false)`。
  - 仍无快照 → 网关返回 `503 account_model_permissions_unknown`；快照中无此模型 → 网关直接返回 `403 account_model_unavailable`（“当前账号没有该模型的使用权限”），天然在网关层拦截套餐外模型且不误标 Cookie 失效。
- 因此 **`models.refresh` 成功时（包括命中插件缓存时）必须返回完整快照**：
  `{"refreshed": true, "count": N, "models": [...], "meta": {"remote": true, "refreshed_at": ...}}`，满足宿主 `RefreshOutcome` 与 `ModelList` 双重反序列化检查（`meta.remote == true`、`count == models.len()`、`refreshed_at >= 0`、每个 `id` 非空），宿主才会调用 `catalog::save` 保存该账号快照并合并进全局展示缓存。
- 失败时返回 `{"refreshed": false, "count": <旧缓存条数>, "message": "<脱敏原因>"}`，宿主保留旧清单。
- `explicit` 但 `modelIds` 为空数组时返回合法的 0 模型清单（宿主对 WASM 允许 `count == 0` 快照落库，立即撤销该账号旧模型权限）；而公开目录本身为空或损坏时返回错误以保留旧目录，两者严格区分。

## 五、与原项目有意不同的修正与强化

1. **Cookie 续期内置化**：原 magpie 依赖外部 `scripts/renew.sh` 定时滑动 90 天窗口（因 magpie 不自动调用 `auth.refresh`）；本移植直接接入宿主凭证维护体系（`capabilities.refresh: true`、`token.expiring`/`token.ensure`/`token.refresh`），且每次续期把 `Set-Cookie` 返回的新 JWE 写回库中（原 `auth.authorize` 只保存提交的旧 Cookie，留待以后 `refresh` 换）。
2. **`reasoning_effort: "none"` 修正**：原 `buildChatBody` 用 `Boolean(body?.reasoning_effort || body?.reasoning)`，`"none"` 字符串会变成 `true`；本实现显式识别 `"none"|"off"|"disabled"|"0"|"false"` 为 `false`。
3. **工具调用改由网关模拟 + 会话隔离**：原项目在插件内自行注入工具提示词、解析并缓冲文本块，再靠 `staleStrip` 清理普通会话里残留的工具块；本移植按 Agent2API 原生 `web_tools` 架构让网关统一模拟，只对 3 个基准白名单模型声明 `toolEmulation`。工具 transcript 请求使用**全新随机 `chatId`** 与原账号普通会话隔离，从架构上消除旧历史污染。非模拟请求中的 `tools`/`tool_calls` 一律显式 400 拒绝。
4. **错误分类符合当前宿主四档 `ErrorClass`**：官方文档骨架里的 `{"kind":"upstream","retryable":...}` 在 v3.7.7 并不存在，宿主 `ErrorClass` 是封闭四档 `token_expired`/`quota_limited`/`content_blocked`/`fatal`。本插件 `classify` 严格按四档输出，且 403 永不判 `token_expired`。401 触发 `refresh_then_switch`（因为 `capabilities.refresh: true` 时 `error_rules` 默认 auth 规则如此）。
5. **流截断不伪装成功**：原 `streamText` 在 EOF 未收到 `finish` 时仍 `end()` 发 `stop`；本实现 EOF 未见 `finish`/`[DONE]` 视为 `ashna_stream_truncated`（502）错误，head 前直接报错供网关换号，head 后发送 `error` 帧并返回 `Err`，不伪造正常结束。
6. **模型视觉能力预检与附件不静默丢弃**：原 `fetch.mjs` 只取“最后一条消息若是 user”的图片，最后一条是 assistant 时图片被悄悄丢掉；本实现有状态会话取最后一条 **user** 消息的图片（早期图片在服务端历史里），并拒绝非 user 图片、非图片附件与未知内容块。已知模型 `supportsImages == false` 时在上传前即返回 400 `ashna_images_unsupported`。
7. **账号快照并发保护（`Session::check`）**：在关键网络步骤前核对宿主 `account.get` 的账号 `id`/`provider`/`identity`/`secret.userId` 与启用状态未变；允许 `cookie` 字段被并发的滑窗续期推进（旧 JWE 在其自身 `exp` 前仍有效），避免后台一次 Cookie 续期把正在流式输出的对话打断成 409。
8. **思考档位以 `deepThinkAllowed` 优先**：线上目录中 `ashna-x1` 的 `reasoningCapability.canDisable` 误标为 `false`（而 `deepThinkAllowed: true` 且 `reasoningNotice` 写明可关思考），因此 `reasoningEffortLevels` 优先尊重 `deepThinkAllowed`，确保默认模型提供 `"none"` 关闭档位。

## 六、预签名 S3 上传的沙箱适配取舍

原项目直接在 Node 中 `fetch(uploadUrl, { method: "PUT" })`，没有域名白名单概念。Agent2API 沙箱要求每个出站 origin 必须在 `wasm.json.origins` 声明，且明确禁止 `*.amazonaws.com`、`*.cloudfront.net` 等共享后缀通配，`account_origin` 也不支持 `PUT`。

在无法离线获知真实 S3 桶名的前提下，实现双通道：
- **Path A（默认已打通）**：精确白名单匹配时，`POST /api/files/upload/client` 登记后通过 `open_resource_timeout("PUT", uploadUrl, filteredHeaders, resourceId, 120_000)` 直传（无 Cookie，`uploadHeaders` 过滤 `cookie`/`authorization`/`host`/`content-length` 等且不额外注入 `Content-Type`，仅缺失对象时补默认类型，核对 `fileKey == sha256(bytes)`）。通过真实 Cookie 实测拿到了线上预签名桶精确域名 `https://ashna-public-upload-artifacts.s3.ap-south-1.amazonaws.com`（孟买区），已直接写入 `wasm.json.origins` 默认白名单，并实测上传 PNG + 视觉问答成功。
- **Path B（最后兜底）**：回退到同源 `POST https://app.ashna.ai/api/convert-image`（multipart `file` + `filePathPrefix: chat/user/<owner>/<chatId>`）。线上实测该接口是给前端 SVG 转换用的，普通 PNG 会返回 HTTP 500，因此仅作兜底保留。
- **扩展机制**：`ASHNA_EXTRA_ORIGINS` 由 `scripts/build.mjs` 合并进打包的 `wasm.json.origins` 并作为环境变量传给 `cargo build`（`build.rs` 声明 `rerun-if-env-changed`，`option_env!("ASHNA_EXTRA_ORIGINS")` 编译进 WASM）。两侧使用完全一致的 `origin_of`/`merge_extra_origins` 规范化规则（精确 `https://host[:port]`，去默认 `:443`、去路径）。

## 七、跨版本 `Error` 序列化兼容

锁定的 beta SDK `Error` 结构体比 `main` 多一个可选字段 `account_semantic`（仅宿主 > 3.7.5 支持；≤ 3.7.5 对 `Failure` 启用 `deny_unknown_fields`）。代码中**从不构造缺字段的 `Error { ... }` 字面量**，一律使用 `Error::http(...)` / `Error::new(...)` 与 `.with_code(...)`，让 `account_semantic` 保持 `None`（`skip_serializing_if` 不输出该键），从而保证序列化产物在 `min_app_version` 覆盖的宿主上不会触发 `plugin_protocol_error`。单元测试中有专门断言验证序列化结果不含 `account_semantic`/`accountSemantic`。
