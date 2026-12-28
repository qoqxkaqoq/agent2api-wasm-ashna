# AshnaAI for Agent2API（`ashna-agent2api`）

将面向 magpie / OpenCode 的第三方插件 [anton1615/magpie-ashna](https://github.com/anton1615/magpie-ashna) 移植为 **Agent2API 官方规范的独立 WASM 提供商插件**（Rust 编译为 `wasm32-unknown-unknown`，ABI 1，无 WASI、无 WASI 运行时依赖）。

- 提供商 ID：`ashna`
- 包 ID：`agent2api-wasm-ashna`
- 包类型：纯后端沙箱插件（`pack.json` 单 provider、单 `wasm32-unknown-unknown` 入口、无 `ui` 目录）
- 协议兼容：`protocol: 1`、`abi: 1`，`min_app_version: "3.7.6"`（代码与清单按 **Agent2API v3.7.7** 源码逐行核对，**强烈建议在 3.7.7 及以上版本使用**）
- 开源许可：MIT（同时保留上游 `magpie-ashna` 的版权声明，见 `LICENSE` 与 `licenses/MIT.txt`）

> **当前验证状态说明（如实声明）**
> 本项目已通过 **23 个离线单元测试、Clippy 零警告、`wasm32-unknown-unknown` release 构建、WASM 段（import/export）二进制检查、ZIP CRC32 与 SHA-256 回读校验、Ed25519 签名载荷验签回环**，并在**官方原版 v3.7.7 客户端二进制**（SHA-256 与官方 Release 校验值一致）的隔离实例中使用**真实 `ashna-web` Cookie** 完成了在线端到端实测，全部通过：
> - 插件安装与热升级、WASM 握手（`ready: true`）、Cookie 在线校验添加账号、8 条 `error_rules` 与 `accountFeatures` 加载；
> - 套餐 `explicit` grant 过滤（该免费账号实测授权 **39 个模型**，未授权的模型被正确排除）；
> - 非流式对话（宿主聚合为标准 `chat.completion`）与流式对话（标准 `chat.completion.chunk` + `data: [DONE]`）；
> - 网关 `tagged_json_v1` 工具模拟（返回标准 `tool_calls` 与正确 JSON 参数）；
> - 原生 S3 预签名 PUT 图片上传与视觉问答（上传 64×64 纯红 PNG，模型正确回答 `Red`）；
> - **余额/额度查询**（`usage.query` 返回真实美元余额与月额度窗口，并写入宿主余额快照供 UI 显示）。
>
> `wasm.json` 中 `verified` 保持 `false` 是因为该字段属于官方认证标记，不用于第三方自测声明。

---

## 一、功能特性（对照原 magpie-ashna）

| 能力 | 实现情况 | 说明 |
| --- | --- | --- |
| Cookie 导入校验 | ✅ | 支持裸 `ashna-web` 值、整条 `Cookie:` 请求头、JSON 对象字符串、`.txt` 文本文件；调用 `/api/auth/session` 在线核验，偶发 `200 null` 间隔 300ms 重试一次 |
| Cookie 自动滑动续期 | ✅ | 每次 `/api/auth/session` 上游都会签发新 JWE（滚动 90 天窗口）；`token.refresh` 捕获 `Set-Cookie` 中最新 `ashna-web` 并通过宿主 `account.update` CAS 写回。内置每 7 天滑窗续期（`token.expiring`/`token.ensure`），不再需要原项目的 `scripts/renew.sh` 外部定时脚本 |
| 套餐模型目录过滤 | ✅ | 公开目录 `/api/model-catalog` + 套餐授权 `/api/plan-foundation-models`（`explicit` 时严格按 `modelIds` 过滤；`explicit` 缺数组时报错保留旧目录，绝不误放行全量目录）。启用 `catalog.accounts.v1` 按账号快照隔离，对话前宿主自动预检模型权限 |
| 流式对话翻译 | ✅ | `POST https://api.ashna.ai/api/chat`（`Content-Type: text/plain`），Vercel AI SDK v5 UI-message SSE → 标准 OpenAI `chat.completion.chunk` SSE。延迟发送 `stream.head(200)`：首帧前的错误可按真实 HTTP 状态码分类并自动换号/续期 |
| 非流式客户端 | ✅ | 由宿主聚合插件输出的标准 Chat SSE（与官方插件一致的单路径架构） |
| 多轮会话历史 | ✅ | 网关传入非空 `session`（由 `ah-thread-id`/`x-opencode-session`/`x-session-id`/`prompt_cache_key`/Claude `metadata.user_id` 等推导）时，使用按账号 uid 隔离的稳定 `chatId`（服务端保留历史，插件只发 system 折叠 + 最新提问），并对同一 `chatId` 加会话锁串行；无 session 时把早期轮次拼成 `User:/Assistant:` transcript 发送 |
| 图片输入与上传 | ✅ | 支持 OpenAI `image_url`/`input_image`、Anthropic `image`、宿主入场 `image_resource`（流式读取核对 sha256，不整体复制进 WASM 内存）、公网 HTTPS URL（`fetch_public` 安全下载）。双通道上传（原生预签名 S3 PUT + 同源 `convert-image` multipart 回退） |
| 工具调用 | ✅（网关模拟） | 按原项目实测白名单对 `ashna-x1`、`kimi-k2.7-code`、`deepseek-v4.1-flash` 声明 `tagged_json_v1` 工具模拟契约，由网关改写请求与解析工具调用；其它模型显式拒绝 `tools`（不静默丢弃） |
| 联网搜索 | ✅ | 插件设置 `webSearch`（默认关闭）映射 `webAccessEnabled`；请求体 `web_search` / `webSearch` / `search_enabled` 布尔值可临时覆盖 |
| 深度思考开关 | ✅ | 支持 `deepThinkEnabled`、`thinking.type`、`reasoning_effort` / `reasoning.effort`、`reasoning` 及网关 `reasoning_patch`；`"none"`/`"off"`/`"disabled"` 正确映射为 `false`（修正原 magpie `Boolean("none") === true` 的瑕疵） |
| 免费套餐形态 | ✅ | 读取 `/api/user-active-plan` 真实美元额度并启用 `capabilities.usage` 与 `account_features.usage`；`default_limiters: []`（避免网关按“余额 < 1”规则误跳过低余额账号）、`concurrency_default: 2`、`long_lived: false` |

### 错误分类纪律（保护账号不误判）

- **HTTP 401**（或明确的会话失效响应）→ 返回带 `status: 401` 的插件错误（`provider_http:` 信封保留真实状态码），`classify` 归为 `token_expired`；网关调用一次 `token.refresh` 尝试滑窗续期并在原账号重试一次。
- **`token.refresh` 确认会话接口 HTTP 401** → 返回标准码 `relogin_required`（无需额外声明即被网关识别），宿主标记 `needs_relogin` 并停止后台无效重试；**偶发 `200 null` 连续两次**在续期时返回 `refresh_unconfirmed` 而非 `relogin_required`，避免把 Ashna 已知的偶发空响应误判为永久登出。
- **HTTP 403** → **绝不归类为 Cookie 失效**：对话接口 403 归为 `account_model_unavailable`（套餐外模型/模型权限不足，`classify` 为 `fatal` status 403），与套餐预检 `account_model_unavailable` 一致；HTML WAF 防护 403 单独按 `503 ashna_waf_challenge` 处理，不误伤模型优先级。
- **HTTP 429** → `quota_limited`（附带解析到的 `resetAt` 与 `upstream_code`）。
- **流截断 / 流内 `error`** → 若尚未发出 `stream.head` 则直接返回 `Err` 让网关正常分类重试；若流已开始则发送一次标准 `{"error": ...}` SSE 帧后返回 `Err`，**绝不伪造 `stop` 或补发 `[DONE]`**。

---

## 二、安装方法

前置要求：Agent2API 主程序（建议 **3.7.7+**），能访问 `https://app.ashna.ai` 与 `https://api.ashna.ai` 的网络。

### 方式 A：本地 ZIP 导入（最快）

本项目已经预编译好插件包：

```text
dist/agent2api-wasm-ashna-0.1.0-wasm32-unknown-unknown.zip
dist/agent2api-wasm-ashna-0.1.0-wasm32-unknown-unknown.zip.sha256
```

1. 打开 Agent2API → 侧边栏 **「插件」** → 右上角 **「更多操作 → 从文件安装…」**。
2. 选择上述 `.zip` 文件，等待网关完成临时区校验并展示预览。
3. 确认安装。**本包是未签名的本地开发包，界面会有黄色“未签名”提示，这是 Agent2API 对未签名包的预期标识，不影响功能。**
4. 若安装后启动失败，在插件卡片底部点击 **「加载诊断」** 查看具体原因（或确认主程序版本是否 ≥ 3.7.7）。

### 方式 B：从 GitHub 仓库直装 / 社区自动收录

将本目录内容推到一个公开的 GitHub 仓库（保持 `Cargo.toml`、`pack.json`、`wasm.json`、`scripts/`、`src/` 等在仓库根目录）：

- **仓库直装**：在你的仓库发布正式 Release 后，在 Agent2API 面板 **「插件」→「更多操作 → 从 GitHub 仓库安装沙箱插件…」** 中输入 `owner/repo`。
- **社区目录自动收录**（让其他人在插件商店直接搜到）：
  1. 给 GitHub 仓库 Topics 添加 **`agent2api-plugin`**。
  2. 发布**正式** GitHub Release（不能是 Draft 或 Prerelease），版本号与 `pack.json.version` 对应（例如 tag `v0.1.0` 对应 `0.1.0`）。
  3. Release 资产必须包含命名严格为 **`{pack.id}-{pack.version}-wasm32-unknown-unknown.zip`** 的文件（即 `agent2api-wasm-ashna-0.1.0-wasm32-unknown-unknown.zip`），建议同时上传同名 `.sha256` 文件。Git Tag 根目录须含 `pack.json` 与 `wasm.json`。
  4. 仓库自带 `.github/workflows/release.yml`：推送 `v*` 标签即可自动编译、验证并上传这两个文件到 Release。
- 如需关闭发布包的未签名黄标，需要自己的 Ed25519 签名密钥并在打包时设置 `AGENT2API_WASM_SIGNING_KEY` 与 `AGENT2API_WASM_SIGNING_KEY_ID`（见构建章节；社区商店收录的包按官方规则校验来源）。

---

## 三、添加 Ashna 账号并获取 Cookie

1. 在浏览器中打开 [https://app.ashna.ai](https://app.ashna.ai) 并登录你的账号。
2. 按 `F12` 打开开发者工具：
   - 方式一：**Application（应用程序）** → 左侧 **Storage → Cookies → `https://app.ashna.ai`** → 找到名称 `ashna-web` 的那一行 → 双击 **Value** 复制整串值。
   - 方式二：**Network（网络）** → 刷新页面 → 点任意发往 `ashna.ai` 的请求 → **Headers → Request Headers → Cookie** → 复制整条请求头值。
3. 回到 Agent2API 面板，在 **「添加账号」** 中选择 **`AshnaAI`**：
   - 选择 **「Ashna 会话 Cookie」** 登录方式（对应 `methodIndex: 0`），在 `ashna-web Cookie` 输入框粘贴刚才的值（支持裸值、带 `ashna-web=` 前缀或整条 `Cookie:` 请求头，粘贴前后空白会自动处理）。
   - 可在「备注名」填写便于区分的名字（也可留空，插件自动使用账号昵称或 Cookie 尾号）。
4. 插件会立即请求 `https://app.ashna.ai/api/auth/session` 在线验证：
   - 验证通过后会保存服务端签发的最新滑动 Cookie、服务端 `user.id`（用于稳定账号身份去重）与过期时间，并初始化套餐模型目录。
   - 若提示 Cookie 无效，请确认复制的是 `ashna-web` 而不是 `authjs.csrf-token` 或其它键，且账号在网页上仍处于登录状态。
5. **重要：开启模型启停开关（否则调用会报 404「模型已在网关中关闭」）**
   - Agent2API 网关有一个全局设置 **「新获取模型默认自动启用」**（`autoEnableNewModels`），**默认是关闭的**。在官方原版二进制实测确认：新同步进来的模型虽然全部进入了目录，但映射 `enabled` 默认全是 `false`，通过 `/v1/chat/completions` 调用会直接报 `404 model_not_found: 模型已在网关中关闭`（「模型测试」按钮因为走 `ignore_model_gate` 不受此限制）。
   - 两种开启方式任选其一：
     - 到 **「模型管理」** 找到 `AshnaAI` 分组，**勾选启用需要的模型**（可批量全选启用）；
     - 或者在「模型管理」打开 **「新获取模型默认自动启用」** 开关后，再对 Ashna 刷新一次模型（已存在但被默认关闭的模型仍需手动启用一次）。
   - 默认插件只开放 `ashna-x1`、`kimi-k2.7-code`、`deepseek-v4.1-flash` 三个模型的客户端工具模拟（其余模型 `supportsToolCall: false`），具体可用模型列表以该账号套餐授权过滤结果为准（免费套餐实测 39 个模型）。

### 余额与额度查看

- 本插件已启用后端 `capabilities.usage` 与界面 `account_features.usage`。添加账号后：
  - 账号列表的**余额列**会显示可用余额数值与币种（如 `0.73 USD`）；点击行内 **「查询余额」** 按钮或等待自动余额查询（宿主默认每 10 分钟自动查询一次）即可刷新。
  - 明细弹层会显示套餐名（如 `Free Plan` / `套餐 AshnaAI Free Plan`）、每个生效中额度包的剩余金额与上限（如 `$0.7353 / $0.75`）、剩余比例进度条，以及**下次额度重置倒计时**（来自 `nextRenewalDate`）。
  - 口径与 Ashna 官方前端一致：排除 `isQueued` 的未来套餐，汇总非排队额度包的 `userUsableCreditAmount`。免费套餐实测为每月 `$0.75` 美元额度并按月重置；若账号有 `TopUp` 充值包、`Paid` 订阅包也会一并计入汇总与明细窗口。
  - 插件显式声明 `default_limiters: []`，因此**即使余额很低也不会触发网关默认的“余额 < 1 自动跳过账号”规则**；如你希望低余额自动暂停使用，可以在账号设置里自行配置余额限制器。

### 联网搜索与深度思考设置

- **联网搜索默认值**：Agent2API 面板 → 设置中的插件设置（`AshnaAI 设置` / `AshnaAI` 分组）→ 开启 **「默认启用联网搜索」**（字段 `webSearch`）。开启后对话会带 `webAccessEnabled: true`，Ashna 会运行它自己的 `internetSearchTool` 并在回答中引用来源（上游返回的 `tool-*`、`source-url` 等 UI 块会被插件忽略，只透传文本与完成原因）。
- 单次请求临时覆盖：在 OpenAI 请求 JSON 中传 `"web_search": true/false`（也兼容 `"webSearch"`、`"search_enabled"`），优先级高于默认设置。
- **深度思考**：客户端传 `reasoning_effort: "high"`（或非 `"none"` 的档位）开启 `deepThinkEnabled`；传 `"none"` 或 `"reasoning": false` 关闭。上游流**不会把思考内容单独拆成 reasoning 字段**，思考过程由上游混合在文本中输出（与原 magpie-ashna 实测一致）。

---

## 四、图片上传双通道与 `ASHNA_EXTRA_ORIGINS`（重要）

Ashna 官方网页传图分两步：

1. 带 Cookie 请求 `POST https://app.ashna.ai/api/files/upload/client` 拿到预签名 `uploadUrl`（S3 对象存储地址）、`uploadHeaders` 和最终存储 `url`（CloudFront 域名）。
2. 不带 Cookie 把图片原始字节 `PUT` 到 `uploadUrl`。

### Agent2API 沙箱的限制

Agent2API 对插件主动发出的 HTTP 请求强制检查 `wasm.json` 的 `origins` 白名单：

- 只允许**精确** `https://host[:port]` 来源或非共享后缀的单级 `https://*.domain` 通配；
- **`amazonaws.com`、`cloudfront.net` 等云共享后缀明确禁止通配**（防止恶意插件借共享域名外泄凭据）；`account_origin` 委托域名也不支持动态 S3 `PUT`。

由于原项目不开源其 S3 桶名的硬编码配置（桶名只由服务端在登录后动态下发），离线状态下无法预知预签名桶的精确主机名。为此插件实现了**双通道自动上传**：

1. **Path A：原生预签名 S3 `PUT`**（首选，默认即可用）
   - 仅当 `uploadUrl` 的裸 origin 属于已声明精确来源时执行。当前默认 `origins` 已内置线上实测的预签名存储桶 **`https://ashna-public-upload-artifacts.s3.ap-south-1.amazonaws.com`**（AWS 孟买区，精确域名，不触碰 `*.amazonaws.com` 通配禁令），因此**默认构建即可直接原生 S3 直传，无需任何环境变量**。
   - 使用宿主资源句柄（`body_resource`）直传原始字节，不在 WASM 内拼大段 base64；过滤掉 `Cookie`、`Authorization`、`Host`、`Content-Length` 等头，**绝不把账号 Cookie 发给对象存储**；核对服务端 `fileKey` 与本地 SHA-256 一致。
   - 已用真实 Cookie 实测：64×64 PNG 经此通道上传成功后，Ashna 视觉模型正确识别图片颜色。
2. **Path B：同源 `/api/convert-image` multipart 兜底回退**
   - 当 Path A 来源未声明或 PUT 失败（非致命宿主错误）时，自动尝试 `https://app.ashna.ai/api/convert-image`。
   - **实测说明**：该接口在 Ashna 网页前端仅用于 **SVG 格式转换**，用真实 Cookie 测试普通 PNG 时返回 `HTTP 500`（`oops something went wrong`），因此它不能替代原生 S3 通道，仅作为最后兜底保留。若上游返回 401，会作为会话失效错误抛给网关走续期流程。

### 如果上游更换了存储桶域名怎么办？

若未来 Ashna 把上传桶换到了另一个域名（预签名 `uploadUrl` 裸 origin 不在白名单内），或 Path A 出现 403 签名错误，插件会返回包含两条通道失败原因的明确错误，并附上预签名地址的**裸 origin**（只显示裸域名，绝不泄露带签名的 query）。

把该精确来源加入构建环境变量 **`ASHNA_EXTRA_ORIGINS`** 后重新打包导入，即可扩展 Path A 原生 S3 直传白名单（打包脚本会把它同时写入打包后的 `wasm.json.origins` 和编译期常量，两处保持一致）：

```bash
# Linux / macOS
ASHNA_EXTRA_ORIGINS="https://<桶名>.s3.<地域>.amazonaws.com" node scripts/build.mjs

# Windows PowerShell
$env:ASHNA_EXTRA_ORIGINS="https://<桶名>.s3.<地域>.amazonaws.com"; node scripts/build.mjs
```

其它图片规则与限制：

- 仅 `user` 角色消息可携带图片；`system`/`assistant` 消息带图、PDF/文档等非图片 `file` 附件、`tool_use`/`tool_result` 等块一律返回 HTTP 400 **显式拒绝**（不静默丢弃用户附件）。
- 每次请求最多 **5 张**图片（对齐 Ashna 免费聊天文件数量），单图插件上限 **8 MiB**，单次总字节上限 **32 MiB**。原项目记录 Ashna 免费上游自身单文件限制约 5 MB，超出时以上游实际拒绝信息为准。
- 内联 base64 支持 PNG/JPEG/WebP/GIF 以及可识别的 SVG/AVIF/BMP（按魔数嗅探真实格式，不信任伪造 MIME）；公网 URL 仅支持 HTTPS 443 且由宿主 `fetch_public` 下载，宿主仅支持 PNG/JPEG/WebP（公网 GIF 请改用 base64）。
- 有状态会话只上传最后一条 `user` 消息的新图片（历史轮次图片已由服务端按 `chatId` 保存）；无 session 的一次性请求会带上全部 `user` 轮次中的图片（不超过 5 张上限）。

---

## 五、工具调用（`tagged_json_v1` 文本模拟）与限制

Ashna 网页端**不读取客户端提交的 OpenAI `tools` 定义**（它只运行自己服务端配置的工具，如 `internetSearchTool`）。原 magpie 插件自行在插件内注入提示词并解析工具调用块；在 Agent2API 中，标准做法是**由网关统一实现文本工具模拟**：

1. 插件在模型记录上为白名单模型声明：
   `toolEmulation: {"protocol": "tagged_json_v1", "maxPromptChars": 200000}`，且 `supportsToolCall` 原始值为 `false`（对外广告的 `supportsToolCall` 由网关根据全局“网页工具模拟”开关决定）。
2. 白名单与原项目基准测试保持一致，仅 3 个：
   - `ashna-x1`
   - `kimi-k2.7-code`
   - `deepseek-v4.1-flash`
3. 网关 `web_tools::prepare` 激活时，会把完整对话（含 system、工具定义、历史 `tool_calls` 与 `tool` 结果）压缩改写为**单条 `user` 消息**（含 `<agent2api_tool_calls>` 格式指令与 `Conversation JSON:\n[...]`），并剥离 `tools`/`tool_choice` 字段。插件识别该结构后原样作为文本发送给 Ashna。
4. 插件输出纯文本流，网关 `web_tools::wrap` 负责缓冲校验 `<agent2api_tool_calls>` 块并转换为 OpenAI `tool_calls`（只有完整校验通过才会下发工具调用，未闭合或不合法格式不会被当成工具调用发给客户端执行）。

### 为什么工具模拟请求使用全新随机 `chatId`？

普通会话复用 `chatId` 是为了利用 Ashna 服务端保存的历史。但工具模拟改写体**已经包含完整对话 transcript**，如果还复用普通会话的 `chatId`，服务端旧历史会与完整 transcript 叠加重复，并污染正常聊天会话（甚至残留旧工具格式）。因此插件对工具 transcript 一律使用全新随机 `chatId`（对服务端历史视作一次性无状态请求），这也顺带消除了原项目专门处理的 `stale_stripped`（旧历史残留工具块）问题。

### 显式拒绝而非静默丢弃

如果客户端发送了 `tools`/`functions`、非 `"none"` 的 `tool_choice`/`function_call`、`role: "tool"` 历史或非空 `tool_calls`，但满足以下任一情况：

- 网关未开启网页工具模拟；
- 目标模型不在上述 3 个白名单模型内（无 `toolEmulation`）；

插件会明确返回 **HTTP 400 `unsupported_parameter`**，不会悄悄删掉工具参数当作纯文本提问。

### 成功率与上游行为边界（注意格式差异）

- **原项目基准数据**：`61%–67%` 是原项目作者用 `scripts/tool-bench.mjs`、基于其**自有的 ```` ```tool_calls ```` Markdown 围栏提示词格式**测出的成功率（中性工具名与中任务），它**不是**原生 function calling。
- **本插件提示词格式不同**：Agent2API 网关 `web_tools` 只支持 `tagged_json_v1` 协议（要求模型输出 `<agent2api_tool_calls>{"nonce":"<随机48位hex>","calls":[{"name":...,"arguments":{...}}]}</agent2api_tool_calls>`，并严格校验 `nonce` 与 JSON Schema）。本移植沿用原项目的 3 模型白名单作为候选名单，但**未在 `tagged_json_v1` 提示词格式下重新跑过基准测试，实际成功率不能直接套用 61%–67%**，请以你的客户端与工具集实测为准。
- Ashna 是一个**带自有服务端工具的包装代理**：它**会拒绝执行文件系统读写、shell 命令、git 操作等客户端本机任务**（即使你只是让客户端去执行，上游模型也常直接回答“我无法访问你的文件系统”而拒绝输出调用块）。
- 复杂任务、严格 JSON Schema 参数或长对话中，模型可能输出普通文本、遗漏参数或幻觉调用。
- **隐私提醒**：使用工具模拟时，客户端工具的名称、描述、JSON Schema 以及工具执行结果会作为对话文本发送到 Ashna 服务器。请勿在未评估隐私风险的情况下传入敏感凭据或机密文件内容。

---

## 六、从源码构建与测试

### 环境要求

- Rust stable（已安装 `wasm32-unknown-unknown` target）：
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- Node.js **20+**（官方构建脚本同样要求 Node 20+；本项目的脚本**零 npm 依赖**，无需 `npm install`）。
- SDK 来源锁定：`Cargo.toml` 中 `agent2api-wasm-sdk` 固定到 `ProvidersPlugin/Agent2Providers` beta 分支提交 `rev = "5f4daaf81afe335fd138f764ecd3381ee8e5e04b"`，仓库已生成 `Cargo.lock` 保证可复现构建。

### 一键构建与校验

```bash
# 编译 release WASM + 生成 dist/*.zip 与 .zip.sha256 + 自动回读校验
node scripts/build.mjs

# 独立校验已有 ZIP（校验 sha256、CRC32、清单规则、能力依赖、origins、WASM 导入导出）
node scripts/verify.mjs

# 运行 Rust 纯逻辑单元测试（19 个测试覆盖 cookie/时间/目录授权/图片/SSE 状态机/错误分类/登录表单与畸形输入等）
cargo test --lib

# 静态检查（本项目 #![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]）
cargo clippy --lib --tests
```

在**未安装 gcc 的 Windows GNU（`x86_64-pc-windows-gnu`）**机器上跑原生测试时，可临时借用 rustup 自带的 `rust-lld.exe`（注意通过环境变量传入，不要写进项目 `.cargo/config.toml` 以免破坏跨平台构建）：

```bash
# Git Bash
LLD="C:/Users/<你的用户名>/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"
RUSTFLAGS="-C linker=$LLD -C linker-flavor=ld.lld" cargo test --lib
```

### 打包脚本保证的安全属性

`scripts/build.mjs`（及 `lib.mjs`、`verify.mjs`）在打包时强制执行：

- `pack.json` 仅 1 个 provider、`entry` 仅 `wasm32-unknown-unknown`、无 `ui` 字段、入口为包内相对 `.wasm` 路径；
- `wasm.json` 顶层字段严格匹配宿主 `KNOWN_MANIFEST_FIELDS` 白名单（`deny_unknown_fields` 对齐）；`requires` 全部在宿主 `CAPABILITIES` 白名单内且依赖闭包完整；
- `origins` 全部符合宿主 `validate_origin_entry` 规则（精确 HTTPS 或无共享后缀的受控单级通配），总数 ≤ 32；合并 `ASHNA_EXTRA_ORIGINS` 时自动归一化（去路径、去默认 `:443`、主机小写）；
- 编译出的 `.wasm` 魔数/版本正确，体积 ≤ 16 MiB，**解析二进制 import 段确认所有外部 import 的 module 都是 `agent2api`**（不含 `wasi_snapshot_preview1` 等 WASI 导入），并确认导出 `memory` 与四个 `a2a_*` ABI 函数；
- ZIP 体积 ≤ 24 MiB，无路径穿越、无重复文件名、无符号链接，并立即回读解压逐项核对 CRC32；生成与官方格式一致的 `${file}.sha256`（`<hex>  <filename>\n`）。

---

## 七、目录结构

```text
ashna-agent2api/
├── Cargo.toml / Cargo.lock   # Rust 依赖（锁定 SDK beta 提交）与 release 编译配置（lto/opt-level=s/abort）
├── build.rs                  # ASHNA_EXTRA_ORIGINS 变化时触发重编译
├── pack.json                 # 插件包清单（id、version、单 provider、entry、icons、min_app_version）
├── wasm.json                 # 沙箱清单（abi=1、能力 requires、精确 origins、内存与并发）
├── assets/logo.svg           # 原创 SVG 图标（圆角紫青渐变 A 字标，<2 KiB）
├── licenses/MIT.txt          # 打入 ZIP 的 MIT 许可证文本
├── LICENSE                   # 仓库根 MIT 许可证（含上游 Anton 与移植贡献者双版权）
├── src/
│   ├── lib.rs                # 元数据、settings_schema、error_rules、全部 RPC 分发与 export_provider!
│   ├── account.rs            # Session 守卫、Cookie 提取、会话校验、滑窗续期 CAS 写回、动态登录方式
│   ├── models.rs             # 公开目录 + 套餐授权过滤、toolEmulation 白名单、账号目录缓存与刷新
│   ├── images.rs             # 图片解析/魔数校验、流式 sha256、S3 PUT + convert-image 双通道上传
│   ├── prompt.rs             # 工具模拟 transcript 识别、残留工具拒绝、system/transcript 折叠、请求载荷
│   ├── stream.rs             # Vercel UI-message SSE → OpenAI Chat SSE 纯状态机与流转发
│   ├── chat.rs               # conversation 主流程（模型解析、图片预检、锁、text/plain 上游调用）
│   ├── errors.rs             # 上游/网络错误构造、classify 四档 ErrorClass 映射、脱敏
│   ├── util.rs               # sha256、ObjectId、Cookie 提取与校验、ISO8601 解析、脱敏
│   └── tests.rs              # 19 个纯逻辑单元测试（无需真实 Cookie 与宿主）
├── scripts/
│   ├── lib.mjs               # 零依赖 ZIP 写入/回读校验、WASM 段解析、宿主清单规则校验库
│   ├── build.mjs             # 构建、打包、可选签名、自校验入口
│   └── verify.mjs            # 独立 ZIP 验收脚本
├── PORTING.md                # 原 magpie-ashna 到 Agent2API 的逐模块映射与协议差异说明
└── .github/workflows/release.yml  # GitHub 标签发版自动构建工作流
```

---

## 八、隐私、安全与免责声明

- **非官方项目**：本项目是社区第三方移植，与 AshnaAI 官方、Agent2API 官方及原 `magpie-ashna` 作者均无隶属或背书关系。上游网页协议随时可能变更，免费套餐政策与可用模型以 Ashna 官方为准。
- **凭据安全**：`ashna-web` 等同于你的 Ashna 网页登录会话（JWE），请勿分享给他人或提交到公开仓库。插件将 Cookie 仅存储在 Agent2API 账号的 `secret`（私有凭据区）中；公开视图 `public` 仅包含昵称、`uid`、到期时间、≤6 位尾号等非敏感字段（符合宿主 `public_view` 反泄露校验，公开字段绝不包含完整 Cookie）。所有错误日志和返回消息都会用 Cookie 本体做脱敏替换，网络错误不回显带签名的 URL。
- **数据流向**：插件只与 `app.ashna.ai`、`api.ashna.ai` 以及默认精确白名单内的对象存储桶（`ashna-public-upload-artifacts.s3.ap-south-1.amazonaws.com`，或你额外用 `ASHNA_EXTRA_ORIGINS` 声明的对象存储来源，仅上传原始图片字节、绝不携带 Cookie）通信。对话文本、系统提示词、折叠的历史记录以及工具模拟中的工具定义与结果都会发送到 Ashna 上游处理。图片上传到 Ashna 的对象存储后，上游会对文件打 7 天 TTL 标签（来自原项目 PROTOCOL.md 实测）。
- **使用边界**：请遵守 Ashna 的服务条款与速率限制，合理控制并发（插件默认账号并发为 2，与上游网页使用强度相符）。

---

## 附录：官方客户端逆向核验与真实宿主测试记录

为确认本插件与**真实发布的官方客户端二进制**（而非仅源码或文档）行为一致，我们下载并核验了官方 v3.7.7（`aimod-cc/Agent2API` tag `v3.7.7`，commit `ea45a84f`）的桌面 NSIS 安装包 `Agent2API_3.7.7_x64-setup.exe` 与独立服务端包 `agent2api-server-windows-amd64.zip`：

### 1. 二进制与前端来源核验

- `agent2api-server-windows-amd64.zip` 的 SHA-256（`111781ae…e437`）与官方 `.sha256` 资产一致；NSIS 安装包的 SHA-256（`526282c6…5100`）与官方更新源 `releases.json` 记录一致。
- 用 7-Zip 解开 NSIS 包：桌面客户端为单文件 `agent2api.exe`（Tauri 壳内嵌 `agent2api_server` lib，约 61 MB）。二进制字符串比对确认它与 `agent2api-server.exe` 包含完全一致的插件宿主校验文案（`Wasm 提供商身份与安装清单不一致`、`当前账号没有该模型的使用权限`、`当前账号的模型权限尚未取得`、`插件刷新缺少同次真实远程模型快照`、`插件请求地址未获网络授权` 等），即桌面版与服务端版共享同一套插件协议。
- 发布包内 `ui/` 前端 302 个文件与 `v3.7.7` tag 源码树 SHA-256 **零差异**；逐行追踪了 `add-account-modal-*.js`（`Zs`/`qi`）→ `ui.js`（`Bk`/`ys`）→ `POST /api/accounts` 的真实提交载荷。
- 二进制中存在 `Profile`（`protocol` + `maxPromptChars`）与 `web_tools/parser.rs` 符号路径，`tagged_json_v1` 因 13 字节短字符串比较被 LLVM 内联为立即数而未出现在连续字符串池中，工具模拟协议在 Release 中完整启用。
- 发现宿主 `CONTROL_TIMEOUT` 为 10 秒而 `NETWORK_TIMEOUT` 为 120 秒：核对 `rpc.rs` 确认 `account.normalize`/`token.ensure`/`token.refresh`/`models.refresh` 均走 120s `network` 通道，`token.expiring`/`classify`/`account.view` 走 10s `control` 通道（本插件这些方法全为纯本地计算，毫秒级完成，无超时风险）。

### 2. 官方原版二进制动态测试（隔离环境，不触碰系统证书与已有实例）

在临时目录、独立端口（127.0.0.1:13065）下运行官方原版 `agent2api-server.exe`，实测结果：
- 未签名本地 ZIP 通过 `POST /api/plugins/install` 直接安装，WASM 握手成功（`ready: true`、`crashes: 0`），`accountFeatures` 与 **8 条 `error_rules` 全部正确加载**（经 `GET /api/routing/errors` 读回验证）。
- `GET /api/session/login/methods?provider=ashna` 返回 `success: true`，`auth.methods` 字段格式通过宿主严格校验。
- 假 Cookie 提交 `POST /api/accounts`：真实打到 `https://app.ashna.ai/api/auth/session`，上游对无效 JWE 返回 **HTTP 200 `null`**（非 401），本插件按预期重试一次后返回明确失效提示。
- 假凭据账号调用 `POST /api/models/refresh`：真实拉取公开目录成功，`plan-foundation-models` 返回 HTTP 401，本插件按预期返回 `refreshed: false` 保留清单，不标崩溃。

### 3. 通过逆向与实测发现并已在当前交付包中修复的问题

1. **Cookie 提取顶层兜底误取 `provider` 值（严重，实测复现）**：原 `extract_cookie_value` 在表单凭证为空或含空格不合法时，会继续对 payload 顶层做单字符串兜底，把 `"provider": "ashna"` 的值 `"ashna"` 当作 Cookie 发到上游，导致 4 种不同畸形输入全部返回误导性的“上游连续两次返回空会话”。已修复：单字段兜底仅限 `inputs` 内部，凭证字段命中但格式非法立即返回 HTTP 400 明确原因（实测修复后 4 个畸形输入均在 3ms 内本地返回正确 400，零网络请求）。
2. **会话探测对偶发网络层失败无重试（实测复现）**：真实测试中约 1/5 概率出现单次连接在 ~500ms 失败（连接重置/抖动），导致正确 Cookie 也可能偶发报“网络请求失败”。已修复：会话探测、目录拉取、套餐授权查询均对网络层错误/超时/5xx/429 增加一次 300ms 间隔重试（401 绝不重试）；网络错误附带过滤后的宿主错误码标签（不含 URL/Cookie）。修复后在官方宿主连测 6 次全部稳定返回一致结果。
3. **`ashna-x1` 思考档位漏 `"none"`（线上目录实测确认）**：线上 `ashna-x1` 的 `reasoningCapability` 字段自相矛盾地标注 `canDisable: false`，但 `deepThinkAllowed: true` 且 `reasoningNotice` 说明可关闭思考。已将 `reasoning_levels` 改为 `deepThinkAllowed` 优先，`ashna-x1` 正确提供 `["none", "high"]`。
4. **S3 预签名请求头细节**：`uploadHeaders` 为对象时严格只使用服务端下发的头（不额外注入 `Content-Type`），仅缺失时补默认类型，与原项目 `??` 逻辑完全一致；`image_resource` 校验放宽对未知附加键的限制以兼容未来宿主字段。

### 4. 真实 Cookie 全链路在线实测结果（第二轮，官方 v3.7.7 原版二进制）

在隔离实例（独立临时数据库、127.0.0.1:13065，不触碰用户正在运行的实例）中使用真实 `ashna-web` Cookie 实测：

- **添加账号**：`POST /api/accounts` HTTP 200，昵称与 `uid` 正确落库；套餐接口返回 `planPolicyType: "free"`，`explicit` 授权 39 个模型，同步后 `mappings` 中 39 个条目全部 `carried: true, dangling: false`。
- **模型默认关闭门禁（宿主默认策略，非插件故障）**：官方网关 `modelRules.autoEnableNewModels` 默认 `false`，首次同步的模型会被种子逻辑写入 `disabled`，`/v1/chat/completions` 返回 `404 模型已在网关中关闭`（模型测试按钮不受限）。在「模型管理」启用模型后全部恢复正常——已在安装章节显著提示。
- **非流式对话**：`ashna-x1` HTTP 200（2.62s），返回标准 `chat.completion`，内容 `PONG`，`finish_reason: "stop"`。
- **流式对话**：`ashna-x1` HTTP 200（2.89s），输出标准 `chat.completion.chunk` 增量与 `data: [DONE]`。
- **工具模拟**：带 `get_weather` 函数工具与 `tool_choice: "auto"` 请求，网关 `tagged_json_v1` 模拟成功，HTTP 200（3.86s），返回标准 `finish_reason: "tool_calls"` 与参数 `{"city":"Beijing"}`。
- **套餐外模型拦截**：请求未授权的 `gpt-5.5` 返回 `404 model_not_found`（不在套餐目录内）。
- **余额查询根因与实测**：原插件参考的 `magpie-ashna` 把 `usage` 写死为 `{plan:"Free", windows:[]}`，但 Ashna 实际上存在真实美元额度体系（`GET https://app.ashna.ai/api/user-active-plan` 的 `data.userActivePlans[].userUsableCreditAmount` / `creditRefillAmount` / `nextRenewalDate`）。改为读取该接口并启用 `usage` 标志后，官方宿主 `GET /api/accounts/usage` 实测返回 `queryStatus: "success"`、`available: 0.7336`、`unit: "USD"`、窗口 `view: "$0.7336 / $0.75"`、`remainingPercent: 97.81`、`resetsAt` 重置倒计时，且 `/api/accounts/usage/snapshot` 已同步落库供 UI 直接读取。
- **图片上传与视觉问答**：上传 64×64 纯红 PNG，捕获到真实预签名桶 origin `https://ashna-public-upload-artifacts.s3.ap-south-1.amazonaws.com`（同时实测同源 `convert-image` 对普通 PNG 返回 HTTP 500）。将该精确桶域名加入默认 `origins` 后，原生 S3 PUT 一次成功，模型 HTTP 200（7.00s）正确回答 `Red`。
