use agent2api_wasm_sdk::{json, Error, Value};

fn text_field<'a>(value: &'a Value, paths: &[&str]) -> Option<&'a str> {
    paths
        .iter()
        .find_map(|path| value.pointer(path).and_then(Value::as_str))
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

pub fn body_message(body: &Value, fallback: &str) -> String {
    text_field(
        body,
        &["/error/message", "/message", "/msg", "/error", "/errorText"],
    )
    .or_else(|| body.as_str().map(str::trim).filter(|text| !text.is_empty()))
    .unwrap_or(fallback)
    .chars()
    .take(600)
    .collect()
}

pub fn body_code_str(body: &Value) -> String {
    ["/providerCode", "/code", "/error/code"]
        .iter()
        .filter_map(|path| body.pointer(path))
        .find_map(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

pub fn upstream_numeric_code(body: &Value) -> Option<i64> {
    ["/upstreamCode", "/code", "/error/code"]
        .iter()
        .find_map(|path| body.pointer(path).and_then(Value::as_i64))
}

pub fn reset_at_from(body: &Value) -> Option<i64> {
    ["/resetAt", "/reset_at", "/retryAfterMs"]
        .iter()
        .find_map(|path| body.pointer(path).and_then(Value::as_i64))
        .filter(|at| *at > 0)
}

/// 上游在 HTTP 200 或非 200 JSON 中夹带业务鉴权失败时的真实状态码。
pub fn effective_upstream_status(default_status: u16, body: &Value) -> u16 {
    if default_status == 401 {
        return 401;
    }
    if let Some(code) = body
        .pointer("/statusCode")
        .or_else(|| body.pointer("/status"))
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|code| (400..600).contains(code))
    {
        if code == 401 {
            return 401;
        }
        if default_status == 200 {
            return code;
        }
    }
    let code = body_code_str(body).to_ascii_lowercase();
    if code.starts_with("unauthorized") {
        return 401;
    }
    if default_status == 200 && !code.is_empty() {
        if code.starts_with("forbidden") {
            return 403;
        }
        if code.contains("rate_limit") || code.contains("too_many") {
            return 429;
        }
        if code.starts_with("bad_request") {
            return 400;
        }
    }
    default_status
}

/// 网关 `ErrorClass` 四档封闭枚举：token_expired / quota_limited / content_blocked / fatal。
/// 重要：403 永远不归为 token_expired（Ashna 套餐外模型返回 403，但 Cookie 仍有效）。
pub fn classify(params: &Value) -> Value {
    let raw_status = params["status"].as_u64().unwrap_or(502);
    let status = u16::try_from(raw_status).unwrap_or(502);
    let body = &params["body"];
    let effective = effective_upstream_status(status, body);
    let code_lc = body_code_str(body).to_ascii_lowercase();
    let message = body_message(body, "Ashna 上游请求失败");
    let upstream_code = upstream_numeric_code(body);
    let reset_at = reset_at_from(body);

    let is_auth = effective == 401
        || body["signIn"] == "expired"
        || matches!(
            code_lc.as_str(),
            "ashna_session_expired" | "ashna_relogin_required" | "relogin_required"
        );
    if is_auth {
        return json!({ "kind": "token_expired", "message": message });
    }
    if effective == 429 || code_lc == "ashna_rate_limited" {
        return json!({
            "kind": "quota_limited", "reset_at": reset_at, "message": message,
            "upstream_code": upstream_code, "status": 429
        });
    }
    if body["finish_reason"] == "content_filter" || code_lc == "content_blocked" {
        let st = if (400..600).contains(&effective) { effective } else { 400 };
        return json!({
            "kind": "content_blocked", "status": st, "message": message, "upstream_code": upstream_code
        });
    }
    let fatal_status = if (400..600).contains(&effective) { effective } else { 502 };
    json!({
        "kind": "fatal", "status": fatal_status, "message": message, "upstream_code": upstream_code
    })
}

/// 构造带 `status` 的 SDK Error；宿主 wasm/errors.rs 会将其封装成 `provider_http:` 信封并保留真实状态码。
pub fn upstream_error(status: u16, raw: &[u8], context: &str, secrets: &[&str]) -> Error {
    let parsed: Value = serde_json::from_slice(raw).unwrap_or_else(|_| {
        Value::String(String::from_utf8_lossy(raw).chars().take(600).collect())
    });
    let effective = effective_upstream_status(status, &parsed);
    let raw_detail = body_message(&parsed, "无详细错误信息");
    let clean_detail = crate::util::redact(&raw_detail, secrets, 240);

    if effective == 401 {
        return Error::http(
            401,
            format!("{context}：Ashna 登录态无效或已过期（HTTP 401）：{clean_detail}"),
        )
        .with_code("ashna_session_expired");
    }
    if effective == 429 {
        let reset_at = reset_at_from(&parsed);
        let mut error = Error::http(429, format!("{context}：Ashna 请求过于频繁或额度窗口受限（HTTP 429）：{clean_detail}"))
            .with_code("ashna_rate_limited");
        error.reset_at = reset_at;
        error.upstream_code = upstream_numeric_code(&parsed);
        return error;
    }
    let st = if (400..600).contains(&effective) { effective } else { 502 };
    let hint = if st == 403 {
        format!("（HTTP 403，可能是该模型不在当前套餐授权内或账号权限受限）：{clean_detail}")
    } else {
        format!("（HTTP {st}）：{clean_detail}")
    };
    let mut error = Error::http(st, format!("{context}失败{hint}")).with_code("ashna_upstream");
    error.upstream_code = upstream_numeric_code(&parsed);
    error
}

fn safe_host_code_tag(code: Option<&str>) -> String {
    let cleaned: String = code
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(48)
        .collect();
    if cleaned.is_empty() { String::new() } else { format!("（宿主错误码：{cleaned}）") }
}

/// 网络层错误不外显原始 URL（避免泄露预签名 S3 URL 中的签名查询参数）。
pub fn network_error(err: &Error, context: &str) -> Error {
    match err.code.as_deref() {
        Some(code @ ("aborted" | "plugin_unavailable")) => {
            Error::http(503, format!("{context}调用已中断或宿主不可用")).with_code(code)
        }
        Some("plugin_resource_limit") => {
            Error::http(503, format!("{context}达到宿主资源上限，请减少图片数量或新建会话"))
                .with_code("plugin_resource_limit")
        }
        Some("plugin_request_too_large") => {
            Error::http(413, format!("{context}请求正文超过宿主大小上限")).with_code("plugin_request_too_large")
        }
        Some("forbidden") => Error::http(403, format!("{context}目标地址未被插件 origins 白名单或宿主权限放行"))
            .with_code("ashna_origin_forbidden"),
        Some("timeout") => Error::http(504, format!("{context}请求超时，请检查网络或出网代理")).with_code("timeout"),
        _ => {
            let tag = safe_host_code_tag(err.code.as_deref());
            Error::http(502, format!("{context}网络请求失败{tag}，请检查网络或出网代理")).with_code("ashna_network")
        }
    }
}

/// 流已开始（已发 stream.head）后的错误事件：不伪造 stop，由宿主终止流。
pub fn stream_event(error: &Error) -> Value {
    json!({
        "error": {
            "message": error.message,
            "status": error.status.unwrap_or(502),
            "code": error.code,
            "upstream_code": error.upstream_code,
            "type": if error.status == Some(429) { "rate_limit_error" } else { "upstream_error" }
        }
    })
}
