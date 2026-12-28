use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::util;

const TRANSCRIPT_START_1: &str = "Client tools are available and are executed ONLY by the client application";
const TRANSCRIPT_START_2: &str = "Continue the following complete client conversation.";
const CONVERSATION_MARKER: &str = "\nConversation JSON:\n";

#[derive(Debug)]
pub struct PromptPlan {
    pub text: String,
    pub chat_id: String,
    pub is_tool_transcript: bool,
    pub stateless: bool,
    pub web_search: bool,
    pub deep_think: bool,
}

fn message_text(content: &Value) -> String {
    util::text_of(content)
}

/// 识别网关 `web_tools::prepare` 生成的单 user 消息工具模拟改写体。
pub fn is_gateway_tool_transcript(messages: &Value) -> bool {
    let Some(list) = messages.as_array() else { return false };
    if list.len() != 1 || list[0]["role"].as_str() != Some("user") {
        return false;
    }
    let text = message_text(&list[0]["content"]);
    let trimmed = text.trim_start_matches(['\n', '\r', ' ', '\t']);
    let head_match = trimmed.starts_with(TRANSCRIPT_START_1) || trimmed.starts_with(TRANSCRIPT_START_2);
    head_match && (text.contains(CONVERSATION_MARKER) || text.contains("Conversation JSON:\n"))
}

fn tools_present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(items) => !items.is_empty(),
        _ => true,
    }
}

fn choice_disabled(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(mode)) => mode == "none",
        _ => false,
    }
}

/// 非网关工具 transcript 请求中若残留客户端工具声明/工具历史，必须显式拒绝而非静默丢弃。
pub fn reject_unsupported_tools(body: &Value) -> Result<()> {
    if tools_present(&body["tools"]) || tools_present(&body["functions"]) {
        return Err(Error::http(
            400,
            "当前模型未启用网关文本工具模拟（不在工具白名单内或网关已关闭模拟），已拒绝携带 tools 的请求",
        )
        .with_code("unsupported_parameter"));
    }
    if !choice_disabled(body.get("tool_choice")) || !choice_disabled(body.get("function_call")) {
        return Err(Error::http(400, "当前模型不支持非 none 的 tool_choice / function_call 参数")
            .with_code("unsupported_parameter"));
    }
    if let Some(messages) = body["messages"].as_array() {
        for message in messages {
            let role = message["role"].as_str().unwrap_or("");
            if matches!(role, "tool" | "function") {
                return Err(Error::http(400, "当前模型不支持客户端工具结果消息（role=tool/function）")
                    .with_code("unsupported_parameter"));
            }
            if message["tool_calls"].as_array().is_some_and(|calls| !calls.is_empty())
                || message["tool_calls"].is_string()
            {
                return Err(Error::http(400, "当前模型不支持历史消息中的 tool_calls 工具调用记录")
                    .with_code("unsupported_parameter"));
            }
            if message.get("function_call").is_some_and(|v| !v.is_null()) {
                return Err(Error::http(400, "当前模型不支持历史消息中的 function_call 记录")
                    .with_code("unsupported_parameter"));
            }
        }
    }
    Ok(())
}

pub fn deep_think(body: &Value) -> bool {
    if let Some(flag) = body["deepThinkEnabled"].as_bool() {
        return flag;
    }
    if let Some(kind) = body.pointer("/thinking/type").and_then(Value::as_str) {
        match kind.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => return false,
            "enabled" | "adaptive" => return true,
            _ => {}
        }
    }
    let effort = body["reasoning_effort"]
        .as_str()
        .or_else(|| body.pointer("/reasoning/effort").and_then(Value::as_str))
        .or_else(|| body["reasoning"].as_str());
    if let Some(text) = effort {
        let normalized = text.trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            return !matches!(normalized.as_str(), "none" | "off" | "disabled" | "0" | "false");
        }
    }
    match &body["reasoning"] {
        Value::Bool(flag) => *flag,
        Value::Object(map) => map.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        _ => false,
    }
}

pub fn web_search(body: &Value, setting_default: bool) -> bool {
    for key in ["web_search", "webSearch", "search_enabled"] {
        if let Some(flag) = body.get(key).and_then(Value::as_bool) {
            return flag;
        }
    }
    setting_default
}

pub fn stable_chat_id(account_scope: &str, session: &str) -> String {
    util::object_id_from_seed(&format!("ashna:{account_scope}:{session}"))
}

fn is_24_hex(value: &str) -> bool {
    value.len() == 24 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn plan_prompt(
    body: &Value,
    session: &str,
    random_chat_id: &str,
    account_scope: &str,
    web_search_default: bool,
    image_count: usize,
) -> Result<PromptPlan> {
    let messages = body["messages"]
        .as_array()
        .filter(|list| !list.is_empty())
        .ok_or_else(|| Error::http(400, "Ashna 对话请求必须包含非空 messages 数组").with_code("invalid_request"))?;

    for message in messages {
        match message["role"].as_str().unwrap_or("") {
            "system" | "developer" | "user" | "assistant" => {}
            "tool" | "function" => {
                return Err(Error::http(400, "当前请求包含工具历史，但该模型未启用网关文本工具模拟")
                    .with_code("unsupported_parameter"));
            }
            other => {
                let safe: String = other.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect();
                return Err(Error::http(400, format!("不支持的消息角色：{safe}")).with_code("invalid_request"));
            }
        }
    }

    let web = web_search(body, web_search_default);
    let think = deep_think(body);

    if is_gateway_tool_transcript(&body["messages"]) {
        let text = message_text(&messages[0]["content"]);
        if text.trim().is_empty() && image_count == 0 {
            return Err(Error::http(400, "工具模拟会话内容为空").with_code("invalid_request"));
        }
        // 关键隔离：网关工具模拟已将完整对话压入单条消息；绝不复用普通会话的 chatId，
        // 否则 Ashna 服务端历史会与完整 transcript 叠加重复，也会污染普通会话。
        let chat_id = if is_24_hex(random_chat_id) {
            random_chat_id.to_string()
        } else {
            util::new_object_id()?
        };
        return Ok(PromptPlan {
            text,
            chat_id,
            is_tool_transcript: true,
            stateless: true,
            web_search: web,
            deep_think: think,
        });
    }

    reject_unsupported_tools(body)?;

    let stateless = session.trim().is_empty();
    let last_user_idx = messages
        .iter()
        .rposition(|m| m["role"].as_str() == Some("user"))
        .ok_or_else(|| Error::http(400, "请求至少需要一条 user 消息").with_code("invalid_request"))?;

    let prompt = message_text(&messages[last_user_idx]["content"]).trim().to_string();
    if prompt.is_empty() && image_count == 0 {
        return Err(Error::http(400, "最后一条 user 消息没有可发送的文本或图片内容").with_code("invalid_request"));
    }

    let system = messages
        .iter()
        .filter(|m| matches!(m["role"].as_str(), Some("system" | "developer")))
        .map(|m| message_text(&m["content"]).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");

    let history = if stateless {
        let mut lines = Vec::new();
        for m in messages.iter().take(last_user_idx) {
            let role = m["role"].as_str().unwrap_or("");
            if !matches!(role, "user" | "assistant") {
                continue;
            }
            let text = message_text(&m["content"]).trim().to_string();
            if text.is_empty() {
                continue;
            }
            let who = if role == "assistant" { "Assistant" } else { "User" };
            lines.push(format!("{who}: {text}"));
        }
        lines.join("\n\n")
    } else {
        String::new()
    };

    let text = [system, history, prompt]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");

    let chat_id = if stateless {
        if is_24_hex(random_chat_id) { random_chat_id.to_string() } else { util::new_object_id()? }
    } else {
        stable_chat_id(account_scope, session)
    };

    Ok(PromptPlan {
        text,
        chat_id,
        is_tool_transcript: false,
        stateless,
        web_search: web,
        deep_think: think,
    })
}

pub fn build_chat_payload(
    plan: &PromptPlan,
    model_id: &str,
    message_id_24hex: &str,
    request_id_24hex: &str,
    mut image_parts: Vec<Value>,
) -> Result<Value> {
    if !plan.text.is_empty() {
        image_parts.push(json!({ "type": "text", "text": plan.text.as_str() }));
    }
    if image_parts.is_empty() {
        return Err(Error::http(400, "Ashna 消息 parts 为空（需要文本或图片）").with_code("invalid_request"));
    }
    let chat_id = if is_24_hex(&plan.chat_id) {
        plan.chat_id.clone()
    } else {
        util::object_id_from_seed(&plan.chat_id)
    };
    let msg_id = if is_24_hex(message_id_24hex) {
        message_id_24hex.to_string()
    } else {
        util::object_id_from_seed(message_id_24hex)
    };
    let req_seed = if is_24_hex(request_id_24hex) {
        request_id_24hex.to_string()
    } else {
        util::object_id_from_seed(request_id_24hex)
    };
    let short_req = req_seed.get(..8).unwrap_or("00000000").to_string();
    Ok(json!({
        "chatId": chat_id,
        "id": format!("req-{short_req}"),
        "webAccessEnabled": plan.web_search,
        "advanceModelEnabled": false,
        "temporaryChatEnabled": false,
        "deepThinkEnabled": plan.deep_think,
        "currentSelectedWebMode": { "id": "web", "label": "Web" },
        "currentlySelectedBotModel": { "id": model_id },
        "routePath": "chat",
        "messages": [{
            "id": msg_id,
            "role": "user",
            "parts": image_parts,
        }]
    }))
}
