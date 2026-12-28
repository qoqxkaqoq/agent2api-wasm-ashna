use std::collections::HashSet;

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account::{Session, UA};
use crate::{errors, util};

pub const DEFAULT_MODEL: &str = "ashna-x1";
/// 原 magpie-ashna 工具基准测试通过的三个模型；其它模型不声明 `toolEmulation`。
pub const TOOL_CALL_MODELS: [&str; 3] = ["ashna-x1", "kimi-k2.7-code", "deepseek-v4.1-flash"];
pub const TOOL_EMULATION_MAX_PROMPT_CHARS: u64 = 200_000;

const CATALOG_URL: &str = "https://app.ashna.ai/api/model-catalog";
const PLAN_URL: &str = "https://app.ashna.ai/api/plan-foundation-models";
pub const CATALOG_TTL_MS: i64 = 10 * 60 * 1000;

pub fn tool_emulation_profile() -> Value {
    json!({ "protocol": "tagged_json_v1", "maxPromptChars": TOOL_EMULATION_MAX_PROMPT_CHARS })
}

pub fn supports_tool_emulation(id: &str) -> bool {
    TOOL_CALL_MODELS.contains(&id)
}

fn valid_model_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/'))
}

fn reasoning_levels(entry: &Value) -> Vec<&'static str> {
    // 线上目录实测：ashna-x1 的 reasoningCapability 标注为 {mode:"unsupported", canDisable:false}，
    // 但 deepThinkAllowed=true 且 reasoningNotice 明确可关闭思考 —— 因此开关能力以 deepThinkAllowed 优先。
    if entry["deepThinkAllowed"].as_bool() == Some(true)
        || entry.pointer("/reasoningCapability/canDisable").and_then(Value::as_bool) == Some(true)
    {
        vec!["none", "high"]
    } else {
        vec!["low", "high"]
    }
}

pub fn entry_from_catalog(entry: &Value, default_id: &str) -> Option<Value> {
    let id = entry["id"].as_str().map(str::trim).filter(|id| valid_model_id(id))?;
    let label = entry["label"]
        .as_str()
        .map(str::trim)
        .filter(|label| !label.is_empty())
        .unwrap_or(id);
    let context = entry["contextLimit"]
        .as_u64()
        .filter(|value| *value >= 1024)
        .unwrap_or(128_000)
        .min(10_000_000);
    let max_output = entry["maxOutputTokens"]
        .as_u64()
        .filter(|value| *value >= 256)
        .map_or_else(|| context.clamp(1024, 32_000), |value| value.min(context).min(262_144));
    let images = entry["imageQueryAllowed"].as_bool().unwrap_or(false);
    let reasoning = entry["deepThinkAllowed"].as_bool().unwrap_or(false)
        || entry["reasoningEnabled"].as_bool().unwrap_or(false);
    let mut model = json!({
        "id": id,
        "name": label,
        "upstreamModel": id,
        "maxInputTokens": context,
        "maxOutputTokens": max_output,
        "supportsImages": images,
        // 原始记录恒为 false；对外广告的 supportsToolCall 由网关 web_tools::advertise 按模拟开关决定。
        "supportsToolCall": false,
        "supportsReasoning": reasoning,
        "inputModalities": if images { vec!["text", "image"] } else { vec!["text"] },
        "isDefault": id.eq_ignore_ascii_case(default_id),
    });
    if supports_tool_emulation(id) {
        model["toolEmulation"] = tool_emulation_profile();
    }
    if reasoning {
        model["reasoningEffortLevels"] = json!(reasoning_levels(entry));
    }
    Some(model)
}

fn mark_single_default(models: &mut [Value], preferred: &str) {
    let chosen = models
        .iter()
        .position(|m| m["id"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(preferred)))
        .or_else(|| models.iter().position(|m| m["id"].as_str() == Some(DEFAULT_MODEL)))
        .unwrap_or(0);
    for (idx, model) in models.iter_mut().enumerate() {
        model["isDefault"] = json!(idx == chosen);
    }
}

pub fn fallback_models() -> Value {
    let model = json!({
        "id": DEFAULT_MODEL,
        "name": "Ashna-X1",
        "upstreamModel": DEFAULT_MODEL,
        "maxInputTokens": 400_000,
        "maxOutputTokens": 32_000,
        "supportsImages": true,
        "supportsToolCall": false,
        "supportsReasoning": true,
        "reasoningEffortLevels": ["none", "high"],
        "inputModalities": ["text", "image"],
        "isDefault": true,
        "synthetic": true,
        "toolEmulation": tool_emulation_profile(),
    });
    json!({ "models": [model], "meta": { "remote": false, "refreshed_at": 0 } })
}

/// 将公开目录与套餐授权交集转换为网关 ModelRecord 列表（纯函数，便于单测）。
pub fn models_from_catalog(catalog: &Value, grant: Option<&HashSet<String>>) -> Result<Vec<Value>> {
    let entries = catalog["foundationModels"]
        .as_array()
        .filter(|entries| !entries.is_empty() && entries.len() <= 4096)
        .ok_or_else(|| Error::http(502, "Ashna 公开模型目录 foundationModels 为空或格式无效").with_code("ashna_catalog_invalid"))?;
    let preferred = catalog
        .pointer("/defaults/defaultFoundationModelId")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_MODEL);
    let mut seen = HashSet::new();
    let mut models = Vec::new();
    for entry in entries {
        let Some(raw_id) = entry["id"].as_str() else { continue };
        if let Some(allowed) = grant {
            if !allowed.contains(raw_id) {
                continue;
            }
        }
        if let Some(model) = entry_from_catalog(entry, preferred) {
            let key = model["id"].as_str().unwrap_or("").to_ascii_lowercase();
            if seen.insert(key) {
                models.push(model);
            }
        }
    }
    // explicit 授权为空集是合法的 0 权限清单（宿主 WASM 允许 count=0 快照，立即撤销旧模型权限）；
    // 仅在公开目录本身损坏/为空时返回 Err 让 models.refresh 保留旧目录。
    if !models.is_empty() {
        mark_single_default(&mut models, preferred);
    }
    Ok(models)
}

/// 解析 plan-foundation-models 响应中的 explicit 授权集合（纯函数）。
pub fn grant_from_plan(plan_body: &Value) -> Result<Option<HashSet<String>>> {
    let business_401 = plan_body.pointer("/statusCode").and_then(Value::as_u64) == Some(401)
        || plan_body.pointer("/status").and_then(Value::as_u64) == Some(401)
        || errors::body_code_str(plan_body).to_ascii_lowercase().starts_with("unauthorized");
    if business_401 {
        return Err(Error::http(401, "Ashna 套餐授权接口返回业务 401，会话无效或已过期").with_code("ashna_session_expired"));
    }
    let grant = &plan_body["data"]["foundationModelsGrant"];
    if grant["kind"].as_str() == Some("explicit") {
        let ids = grant["modelIds"].as_array().ok_or_else(|| {
            Error::http(502, "Ashna 套餐授权声明为 explicit 但缺少 modelIds 数组，已中止以避免误放行全量目录")
                .with_code("ashna_grant_invalid")
        })?;
        let mut set = HashSet::new();
        for item in ids.iter().take(4096) {
            if let Some(id) = item.as_str() {
                set.insert(id.to_string());
            }
        }
        return Ok(Some(set));
    }
    Ok(None)
}

fn is_transient_http_failure(code: Option<&str>, status: Option<u16>) -> bool {
    match code {
        Some("ashna_network" | "timeout") => true,
        Some("ashna_rate_limited") => true,
        Some("ashna_upstream") => status.is_some_and(|s| s >= 500),
        _ => false,
    }
}

fn get_json_with_retry(url: &str, headers: Value, context: &str, secrets: &[&str], invalid_code: &str) -> Result<Value> {
    let mut attempt = 0;
    loop {
        let result: Result<Value> = (|| {
            let response = http::open_timeout("GET", url, headers.clone(), None, 20_000)
                .map_err(|e| errors::network_error(&e, context))?;
            let status = response.status;
            let raw = response
                .bytes(4 * 1024 * 1024)
                .map_err(|e| errors::network_error(&e, context))?;
            if !(200..300).contains(&status) {
                return Err(errors::upstream_error(status, &raw, context, secrets));
            }
            serde_json::from_slice::<Value>(&raw)
                .map_err(|_| Error::http(502, format!("{context}接口返回非 JSON 内容")).with_code(invalid_code))
        })();
        match result {
            Ok(value) => return Ok(value),
            Err(error) if attempt == 0 && is_transient_http_failure(error.code.as_deref(), error.status) => {
                attempt += 1;
                let _ = sdk::sleep(300);
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn fetch_catalog_public() -> Result<Value> {
    let headers = json!({ "Accept": "application/json", "User-Agent": UA });
    let value = get_json_with_retry(CATALOG_URL, headers, "Ashna 模型目录请求", &[], "ashna_catalog_invalid")?;
    if !value.is_object() {
        return Err(Error::http(502, "Ashna 公开模型目录不是 JSON 对象").with_code("ashna_catalog_invalid"));
    }
    Ok(value)
}

pub fn fetch_plan_grant(session: &Session) -> Result<Option<HashSet<String>>> {
    let value = get_json_with_retry(
        PLAN_URL,
        session_headers_with_cookie(&session.cookie),
        "Ashna 套餐授权查询",
        &[&session.cookie],
        "ashna_grant_invalid",
    )?;
    grant_from_plan(&value)
}

fn session_headers_with_cookie(cookie: &str) -> Value {
    json!({ "Accept": "application/json", "Cookie": format!("ashna-web={cookie}"), "User-Agent": UA })
}

pub fn fetch_remote(session: &Session) -> Result<Value> {
    session.check()?;
    let catalog = fetch_catalog_public()?;
    session.check()?;
    let grant = fetch_plan_grant(session)?;
    session.check()?;
    let models = models_from_catalog(&catalog, grant.as_ref())?;
    let now = util::now_ms()?;
    Ok(json!({ "models": models, "meta": { "remote": true, "refreshed_at": now } }))
}

fn cached_remote() -> Option<Value> {
    let value = sdk::catalog::cached().ok()?;
    if value["meta"]["remote"] == true && value["models"].as_array().is_some_and(|m| !m.is_empty()) {
        Some(value)
    } else {
        None
    }
}

fn is_fresh(value: &Value, now: i64) -> bool {
    let refreshed_at = value["meta"]["refreshed_at"].as_i64().unwrap_or(0);
    let age = now.saturating_sub(refreshed_at);
    (0..CATALOG_TTL_MS).contains(&age)
}

pub fn list(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(fallback_models());
    }
    let session = Session::load()?;
    session.check()?;
    let cached = cached_remote();
    let now = util::now_ms()?;
    if let Some(value) = &cached {
        if is_fresh(value, now) {
            return Ok(value.clone());
        }
    }
    match fetch_remote(&session) {
        Ok(fresh) => Ok(fresh),
        Err(error) => {
            session.check()?;
            if let Some(value) = cached {
                // 已有该账号的真实远程快照时，网络抖动优先沿用旧清单。
                return Ok(value);
            }
            if error.code.as_deref() == Some("ashna_account_changed") {
                return Err(error);
            }
            // 尚无账号快照时给 meta.remote=false 的静态兜底（宿主不会将其落为远程快照）。
            Ok(fallback_models())
        }
    }
}

pub fn refresh(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(json!({
            "refreshed": false, "count": 0,
            "message": "Ashna 模型目录刷新需要指定账号，未借用其他账号的套餐授权"
        }));
    }
    let session = Session::load()?;
    session.check()?;
    let force = params["force"].as_bool().unwrap_or(false);
    let cached = cached_remote();
    let now = util::now_ms()?;
    if !force {
        if let Some(value) = &cached {
            if is_fresh(value, now) {
                let models = value["models"].clone();
                let count = models.as_array().map(Vec::len).unwrap_or(0);
                // 宿主 catalog.accounts.v1 模式下，即使命中插件缓存也必须返回完整快照供宿主落库。
                return Ok(json!({
                    "refreshed": true, "count": count, "models": models, "meta": value["meta"]
                }));
            }
        }
    }
    match fetch_remote(&session) {
        Ok(list) => {
            session.check()?;
            let models = list["models"].clone();
            let count = models.as_array().map(Vec::len).unwrap_or(0);
            Ok(json!({
                "refreshed": true, "count": count, "models": models, "meta": list["meta"]
            }))
        }
        Err(error) => {
            if matches!(error.code.as_deref(), Some("ashna_account_changed" | "aborted" | "plugin_unavailable")) {
                return Err(error);
            }
            session.check()?;
            let cached_count = cached
                .as_ref()
                .and_then(|value| value["models"].as_array())
                .map(Vec::len)
                .unwrap_or(0);
            Ok(json!({
                "refreshed": false, "count": cached_count,
                "message": session.redact(&error.message)
            }))
        }
    }
}

pub fn meta(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(fallback_models()["meta"].clone());
    }
    Ok(cached_remote().map_or_else(|| fallback_models()["meta"].clone(), |value| value["meta"].clone()))
}

/// 在当前账号快照中查询模型的图片能力；无快照时返回 None（交由上游裁决）。
pub fn supports_images(model_id: &str) -> Option<bool> {
    let cached = sdk::catalog::cached().ok()?;
    let models = cached["models"].as_array()?;
    models
        .iter()
        .find(|m| m["id"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(model_id)))
        .and_then(|m| m["supportsImages"].as_bool())
}

/// 若目录条目携带不同 upstreamModel，则返回真实上游模型名；否则原样返回。
pub fn resolve_upstream_model(model_id: &str) -> String {
    if let Ok(cached) = sdk::catalog::cached() {
        if let Some(models) = cached["models"].as_array() {
            if let Some(found) = models.iter().find(|m| {
                m["id"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(model_id))
            }) {
                if let Some(upstream) = found["upstreamModel"].as_str().filter(|s| !s.is_empty()) {
                    return upstream.to_string();
                }
            }
        }
    }
    model_id.to_string()
}

