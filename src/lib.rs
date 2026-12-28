//! AshnaAI Agent2API WASM 提供商插件（参考 magpie-ashna 上游协议移植）。
//! 仅通过 ashna-web 会话 Cookie 接入免费套餐网页接口；模型按账号套餐过滤，客户端工具由网关按模型声明模拟。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
// SDK 的 Error 结构体为外部固定类型，无法改为 Box 包装。
#![allow(clippy::result_large_err)]

mod account;
mod chat;
mod errors;
mod images;
mod models;
mod prompt;
mod stream;
mod util;

#[cfg(test)]
mod tests;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

const ID: &str = "ashna";
const LABEL: &str = "AshnaAI";

sdk::export_provider!(handle);

fn metadata() -> Value {
    let mut field = sdk::settings::Field::new("webSearch", "默认启用联网搜索", "boolean", json!(false));
    field.description = json!("开启后 Ashna 会在对话中使用其站内联网搜索工具（webAccessEnabled）。客户端请求显式传 web_search / webSearch / search_enabled 布尔值时优先于本默认值。");
    let mut schema = sdk::settings::Schema::new("AshnaAI 设置", vec![field]);
    schema.description = json!("Ashna 对话参数。凭据与模型权限在账号管理中维护。");

    let meta = json!({
        "id": ID,
        "label": LABEL,
        "order": 10,
        "capabilities": {
            "chat": true,
            "stateful": true,
            "web_login": false,
            "model_refresh": true,
            "refresh": true,
            "usage": true,
            "checkin": false,
            "claims": false,
            "anonymous_default_session": false,
            "env_credentials": false,
            "supports_default_model": false,
            "system_proxy_when_unset": false,
            "sse_model_rewrite": false,
            "refresh_uses_account": true
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "Ashna 会话 Cookie",
                "placeholder": "粘贴 app.ashna.ai 的 ashna-web Cookie 值，或整条 Cookie 请求头",
                "extra_fields": []
            }
        ],
        "default_models": models::fallback_models()["models"],
        "needs_proxy": false,
        "refusal_finishes": ["content_filter"],
        "refusal_markers": [],
        "admin_panels": [],
        "account_features": {
            "usage": true,
            "identifier": ["uid"],
            "expiry": ["expiresAt"],
            "long_lived": false,
            "email_as_name": false,
            "concurrency_default": 2,
            "default_limiters": []
        },
        "usage_query": { "concurrency": 2, "min_interval_ms": 1000 },
        "settings_schema": serde_json::to_value(&schema).unwrap_or(Value::Null),
        "settings_group": { "label": "AshnaAI" }
    });

    // 错误分类纪律：401 归 auth（触发 refresh_then_switch），403 绝不归 auth（Ashna 套餐外模型返回 403）。
    sdk::error_rules::attach(
        meta,
        vec![
            sdk::error_rules::class("auth", &[401], &[]),
            sdk::error_rules::class("rate_limit", &[429], &["ashna_rate_limited"]),
        ],
        vec![],
    )
}

fn reasoning_patch(params: &Value) -> Value {
    let level = params["level"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    match level.as_str() {
        "" => json!({ "action": "skip", "reason": "未指定思考档位" }),
        "none" | "off" | "disabled" => {
            json!({ "action": "set", "field": "deepThinkEnabled", "value": false })
        }
        "minimal" | "low" | "medium" | "high" | "xhigh" | "max" => {
            json!({ "action": "set", "field": "deepThinkEnabled", "value": true })
        }
        _ => json!({ "action": "skip", "reason": "Ashna 网页仅支持深度思考开/关，未知档位不注入" }),
    }
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "provider.info" => Ok(metadata()),
        "ping" => Ok(json!(true)),
        "admin.action" if params["action"] == "auth.methods" => Ok(account::auth_methods()),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        "account.normalize" => account::normalize(&params),
        "account.view" => account::view(&params["secret"]),
        "account.identity" => account::identity_rpc(&params),
        "token.ensure" => account::token_ensure(&params),
        "token.refresh" => account::token_refresh(&params),
        "token.expiring" => account::token_expiring(&params),
        "usage.query" => account::usage_query(&params),
        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "models.meta" => models::meta(&params),
        "conversation" => {
            chat::forward(&params)?;
            Ok(Value::Null)
        }
        "classify" => Ok(errors::classify(&params)),
        "is_error_response" => {
            let status = params["status"].as_u64().unwrap_or(502);
            let mime = params["headers"]
                .as_object()
                .into_iter()
                .flatten()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .and_then(|(_, value)| value.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            Ok(json!(
                !(200..300).contains(&status)
                    || mime.contains("application/json")
                    || mime.contains("text/html")
            ))
        }
        "reasoning_patch" => Ok(reasoning_patch(&params)),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}
