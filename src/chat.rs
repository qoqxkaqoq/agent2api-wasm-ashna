use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account::{Session, UA};
use crate::images::{self, MAX_IMAGES, RawImage};
use crate::prompt::{self, PromptPlan};
use crate::{errors, models, stream, util};

const CHAT_URL: &str = "https://api.ashna.ai/api/chat";
const MAX_CHAT_BODY_BYTES: usize = 32 * 1024 * 1024;

fn valid_model_name(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

fn resolve_model(params: &Value, body: &Value) -> Result<String> {
    let requested = params["wire_model"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| body["model"].as_str().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(models::DEFAULT_MODEL);
    if !valid_model_name(requested) {
        return Err(Error::http(400, format!("模型标识格式无效：{}", util::redact(requested, &[], 80)))
            .with_code("invalid_model"));
    }
    let upstream = models::resolve_upstream_model(requested);
    if !valid_model_name(&upstream) {
        return Err(Error::http(400, "目录中对应的上游模型标识无效").with_code("invalid_model"));
    }
    Ok(upstream)
}

fn collect_images<'a>(body: &'a Value, last_only: bool) -> Result<Vec<RawImage<'a>>> {
    let messages = body["messages"].as_array().ok_or_else(|| {
        Error::http(400, "请求缺少 messages 数组").with_code("invalid_request")
    })?;
    let last_user_idx = messages.iter().rposition(|m| m["role"].as_str() == Some("user"));
    let mut selected = Vec::new();
    for (idx, message) in messages.iter().enumerate() {
        let role = message["role"].as_str().unwrap_or("");
        if !matches!(role, "system" | "developer" | "user" | "assistant") {
            // 角色合法性统一由 plan_prompt 拒绝；这里先跳过工具消息的图片块以免误报图片角色错误。
            continue;
        }
        let (_text, imgs) = images::analyze_content(&message["content"], role)?;
        if role == "user" && (!last_only || Some(idx) == last_user_idx) {
            selected.extend(imgs);
            if selected.len() > MAX_IMAGES {
                return Err(Error::http(
                    400,
                    format!("每次请求最多支持 {MAX_IMAGES} 张图片（当前超过上限）"),
                )
                .with_code("ashna_too_many_images"));
            }
        }
    }
    Ok(selected)
}

fn content_type_of(response: &http::Response) -> String {
    response
        .header_values("content-type")
        .first()
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default()
}

fn build_plan(
    params: &Value,
    body: &Value,
    session: &Session,
    model_id: &str,
    selected_images: &[RawImage<'_>],
    web_default: bool,
) -> Result<PromptPlan> {
    if !selected_images.is_empty() && models::supports_images(model_id) == Some(false) {
        return Err(Error::http(400, format!("当前模型 {model_id} 不支持图片输入（目录标记 imageQueryAllowed=false）"))
            .with_code("ashna_images_unsupported"));
    }
    let session_id = params["session"].as_str().unwrap_or("");
    let random_chat_id = util::new_object_id()?;
    prompt::plan_prompt(
        body,
        session_id,
        &random_chat_id,
        &session.account_key(),
        web_default,
        selected_images.len(),
    )
}

pub fn forward(params: &Value) -> Result<()> {
    let body = &params["body"];
    if !body.is_object() {
        return Err(Error::http(400, "conversation 缺少请求体 body 对象").with_code("invalid_request"));
    }
    let model_id = resolve_model(params, body)?;
    let is_transcript = prompt::is_gateway_tool_transcript(&body["messages"]);
    let stateless = params["session"].as_str().unwrap_or("").trim().is_empty();

    // 图片收集：工具 transcript 或无 session 请求只有单条独立上下文，收集全部 user 图片以免丢失；
    // 有状态普通会话只上传最后一条 user 消息的新图片（早期图片已在 Ashna 服务端 chatId 历史中）。
    let selected_images = collect_images(body, !(stateless || is_transcript))?;
    let web_default = sdk::settings::get("webSearch").ok().and_then(|v| v.as_bool()).unwrap_or(false);

    let session = Session::load()?;
    session.check()?;
    let plan = build_plan(params, body, &session, &model_id, &selected_images, web_default)?;

    // 同一 Ashna chatId 的有状态轮次串行执行，防止并发请求交叉写入服务端会话历史。
    // 锁作用域为 conversation，且本作用域内不再申请任何账号锁。
    let _conversation_lock = if !plan.stateless && !plan.is_tool_transcript {
        Some(sdk::AccountLock::acquire_named_conversation(&plan.chat_id)?)
    } else {
        None
    };
    session.check()?;

    let image_parts = images::upload_images(&selected_images, &session, &plan.chat_id)?;
    session.check()?;

    let message_id = util::new_object_id()?;
    let request_id = util::new_object_id()?;
    let payload = prompt::build_chat_payload(&plan, &model_id, &message_id, &request_id, image_parts)?;
    let raw_body = serde_json::to_vec(&payload)
        .map_err(|_| Error::http(500, "Ashna 对话请求序列化失败").with_code("ashna_serialize"))?;
    if raw_body.len() > MAX_CHAT_BODY_BYTES {
        return Err(Error::http(413, "Ashna 对话请求正文超过 32 MiB 上限，请缩短对话或改用有状态会话")
            .with_code("plugin_request_too_large"));
    }

    // 关键上游协议点：api.ashna.ai（不是 app.ashna.ai），Content-Type 必须是 text/plain。
    let headers = json!({
        "Cookie": session.cookie_header(),
        "Content-Type": "text/plain",
        "Accept": "text/event-stream, */*",
        "User-Agent": UA,
    });
    session.check()?;
    let response = http::open_raw_timeout("POST", CHAT_URL, headers, Some(&raw_body), 600_000)
        .map_err(|e| errors::network_error(&e, "Ashna 对话请求"))?;

    let mime = content_type_of(&response);
    if !(200..300).contains(&response.status) {
        let status = response.status;
        if status == 403 && mime.contains("text/html") {
            return Err(Error::http(503, "Ashna 对话遭遇网页防护拦截（HTTP 403 HTML），请检查出网 IP 或稍后重试")
                .with_code("ashna_waf_challenge"));
        }
        let raw = response.bytes(2 * 1024 * 1024).unwrap_or_default();
        let mut error = errors::upstream_error(status, &raw, "Ashna 对话", &[&session.cookie]);
        if error.status == Some(403) {
            // 403 在 Ashna 代表套餐外模型/权限受限，绝不是 Cookie 失效。
            error.code = Some("account_model_unavailable".to_string());
        }
        return Err(error);
    }

    if mime.contains("application/json") {
        let raw = response.bytes(4 * 1024 * 1024).unwrap_or_default();
        let error = errors::upstream_error(200, &raw, "Ashna 对话返回了 JSON 而非事件流", &[&session.cookie]);
        return Err(error);
    }
    if mime.contains("text/html") {
        return Err(Error::http(502, "Ashna 对话接口返回了 HTML 页面而非 SSE 事件流（入口异常或触发防护）")
            .with_code("ashna_unexpected_response"));
    }

    stream::forward(response, &model_id, &session)
}
