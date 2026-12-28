use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::{errors, util};

pub const WEB_ORIGIN: &str = "https://app.ashna.ai";
pub const API_ORIGIN: &str = "https://api.ashna.ai";
pub const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const SESSION_URL: &str = "https://app.ashna.ai/api/auth/session";
pub const COOKIE_RENEW_INTERVAL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const DEFAULT_EXPIRES_MS: i64 = 90 * 24 * 60 * 60 * 1000;

#[derive(Clone)]
pub struct Session {
    pub cookie: String,
    pub user_id: String,
    pub expires_at: i64,
    pub last_refresh_at: i64,
    record: Option<Value>,
}

fn clean_uid(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        let trimmed = text.trim();
        if !trimmed.is_empty()
            && trimmed.chars().count() <= 128
            && trimmed.chars().all(|ch| !ch.is_control() && !ch.is_whitespace())
        {
            return trimmed.to_string();
        }
    }
    if let Some(num) = value.as_u64() {
        return num.to_string();
    }
    String::new()
}

pub fn clean_label(input: &str, cookie: &str, max_chars: usize) -> String {
    let redacted = input.replace(cookie, "[已隐藏]");
    redacted
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn identity_for_user(user_id: &str) -> String {
    let digest = util::sha256_hex(user_id.as_bytes());
    format!("ashna-user-{}", digest.chars().take(24).collect::<String>())
}

impl Session {
    pub fn from_secret(secret: &Value) -> Result<Self> {
        let raw_cookie = ["cookie", "accessToken", "token"]
            .iter()
            .filter_map(|key| secret.get(*key).and_then(Value::as_str))
            .map(str::trim)
            .find(|text| !text.is_empty())
            .unwrap_or("");
        let cookie = util::cookie_value(raw_cookie);
        if !util::valid_cookie_value(&cookie) {
            return Err(Error::http(401, "Ashna 账号缺少有效的 ashna-web Cookie，请重新导入").with_code("relogin_required"));
        }
        let user_id = clean_uid(&secret["userId"]);
        let expires_at = secret["expiresAt"].as_i64().or_else(|| secret["expiresAt"].as_f64().map(|n| n as i64)).unwrap_or(0);
        let last_refresh_at = secret["lastRefreshAt"].as_i64().unwrap_or(0);
        Ok(Self { cookie, user_id, expires_at, last_refresh_at, record: None })
    }

    pub fn load() -> Result<Self> {
        let record = sdk::account()?;
        let mut session = Self::from_secret(&record["secret"])?;
        session.record = Some(record);
        Ok(session)
    }

    /// 核对账号主键、归属与身份未变且未被停用。
    /// 允许 secret.cookie 被并发的滑窗续期推进（旧 JWE 在其自身 exp 前仍有效，不打断在途流）。
    pub fn check(&self) -> Result<()> {
        let Some(before) = &self.record else { return Ok(()); };
        let current = sdk::account()?;
        let uid_before = before["secret"]["userId"].as_str().unwrap_or("");
        let uid_now = current["secret"]["userId"].as_str().unwrap_or("");
        let user_changed = (!uid_before.is_empty() || !uid_now.is_empty()) && uid_before != uid_now;
        if sdk::account_disabled(&current)
            || user_changed
            || ["id", "provider", "identity"].into_iter().any(|key| current[key] != before[key])
        {
            return Err(Error::http(409, "Ashna 账号或登录身份已变化，已中止本次请求").with_code("ashna_account_changed"));
        }
        Ok(())
    }

    pub fn account_key(&self) -> String {
        if !self.user_id.is_empty() {
            return self.user_id.clone();
        }
        if let Some(record) = &self.record {
            if let Some(id) = record["id"].as_str().filter(|id| !id.is_empty()) {
                return id.to_string();
            }
        }
        let hash = util::sha256_hex(self.cookie.as_bytes());
        hash.chars().take(24).collect()
    }

    pub fn cookie_header(&self) -> String {
        format!("ashna-web={}", self.cookie)
    }

    pub fn redact(&self, input: &str) -> String {
        let mut text = input.to_string();
        if self.cookie.len() >= 4 {
            text = text.replace(&self.cookie, "[已隐藏]");
        }
        util::redact(&text, &[], 800)
    }
}

/// 从多条 Set-Cookie 响应头中取最后出现的有效 ashna-web 值（authjs 每次会话检查都会滑动签发新 JWE）。
pub fn rotated_cookie_from<'a, I: Iterator<Item = &'a str>>(lines: I) -> Option<String> {
    let mut found = None;
    for line in lines {
        let Some(first) = line.split(';').next() else { continue };
        let Some(rest) = first.trim().strip_prefix("ashna-web=") else { continue };
        let candidate = rest.trim().trim_matches(['"', '\'']).trim();
        if util::valid_cookie_value(candidate) {
            found = Some(candidate.to_string());
        }
    }
    found
}

pub fn session_headers(cookie: &str) -> Value {
    json!({
        "Accept": "application/json",
        "Cookie": format!("ashna-web={cookie}"),
        "User-Agent": UA,
    })
}

pub struct VerifiedSession {
    pub cookie: String,
    pub expires_at: i64,
    pub user_id: String,
    pub name: String,
    pub email: String,
}

enum ProbeOutcome {
    Authenticated(VerifiedSession),
    Empty,
    Unauthorized,
}

fn probe_session_once(cookie: &str) -> Result<ProbeOutcome> {
    let now = util::now_ms()?;
    let response = http::open_timeout("GET", SESSION_URL, session_headers(cookie), None, 15_000)
        .map_err(|e| errors::network_error(&e, "Ashna 会话校验"))?;
    let status = response.status;
    let set_cookies: Vec<String> = response
        .header_values("set-cookie")
        .into_iter()
        .map(str::to_string)
        .collect();
    let raw = response
        .bytes(2 * 1024 * 1024)
        .map_err(|e| errors::network_error(&e, "Ashna 会话校验读取"))?;

    if status == 401 {
        return Ok(ProbeOutcome::Unauthorized);
    }
    if !(200..300).contains(&status) {
        return Err(errors::upstream_error(status, &raw, "Ashna 会话校验", &[cookie]));
    }
    let body: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, "Ashna 会话接口返回了非 JSON 内容").with_code("ashna_session_bad_response"))?;
    if body.is_null() {
        return Ok(ProbeOutcome::Empty);
    }
    let user_id = clean_uid(&body["user"]["id"]);
    if user_id.is_empty() {
        return Ok(ProbeOutcome::Empty);
    }
    let rotated = rotated_cookie_from(set_cookies.iter().map(String::as_str));
    let effective_cookie = rotated.unwrap_or_else(|| cookie.to_string());
    let expires_at = body["expires"]
        .as_str()
        .and_then(util::parse_iso8601_ms)
        .filter(|at| *at > now)
        .unwrap_or_else(|| now.saturating_add(DEFAULT_EXPIRES_MS));
    let name = body["user"]["name"].as_str().unwrap_or("").trim().chars().take(100).collect();
    let email = body["user"]["email"].as_str().unwrap_or("").trim().chars().take(200).collect();
    Ok(ProbeOutcome::Authenticated(VerifiedSession {
        cookie: effective_cookie,
        expires_at,
        user_id,
        name,
        email,
    }))
}

fn relogin_error(detail: &str) -> Error {
    Error::http(401, format!("{detail}；请到 app.ashna.ai 重新登录后粘贴新的 ashna-web Cookie")).with_code("relogin_required")
}

fn is_transient_probe_error(error: &Error) -> bool {
    match error.code.as_deref() {
        Some("ashna_network" | "timeout" | "ashna_rate_limited") => true,
        Some("ashna_upstream") => error.status.is_some_and(|s| s >= 500),
        _ => false,
    }
}

/// 对连接重置/超时/5xx/429 等瞬时失败间隔 300ms 重试一次；401、401 之外的参数类错误及宿主中断不重试。
/// 实测 Ashna 经 CDN/跨境链路存在约 1/5 概率的单次连接层失败（~500ms 内 RST），重试一次即可显著降低误判。
fn probe_with_retry(cookie: &str) -> Result<ProbeOutcome> {
    match probe_session_once(cookie) {
        Ok(outcome) => Ok(outcome),
        Err(error) if is_transient_probe_error(&error) => {
            let _ = sdk::sleep(300);
            probe_session_once(cookie)
        }
        Err(error) => Err(error),
    }
}

/// 导入账号时的严格校验：401 立即判失效；偶发 `200 null` 间隔 300ms 重试一次再判失效；网络抖动重试一次。
pub fn verify_cookie(cookie: &str) -> Result<VerifiedSession> {
    match probe_with_retry(cookie)? {
        ProbeOutcome::Authenticated(info) => Ok(info),
        ProbeOutcome::Unauthorized => Err(relogin_error("Ashna 拒绝了该会话 Cookie（HTTP 401）")),
        ProbeOutcome::Empty => {
            let _ = sdk::sleep(300);
            match probe_with_retry(cookie)? {
                ProbeOutcome::Authenticated(info) => Ok(info),
                ProbeOutcome::Unauthorized => Err(relogin_error("Ashna 会话 Cookie 已失效（HTTP 401）")),
                ProbeOutcome::Empty => Err(relogin_error("Ashna 会话接口连续两次返回空会话，Cookie 未通过校验")),
            }
        }
    }
}

fn parse_cookie_text(text: &str) -> Result<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::http(400, "ashna-web Cookie 不能为空").with_code("invalid_credentials"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('"') {
        let parsed: Value = serde_json::from_str(trimmed)
            .map_err(|_| Error::http(400, "Cookie JSON 格式无效").with_code("invalid_credentials"))?;
        return extract_cookie_value(&parsed);
    }
    if trimmed.len() > 64 * 1024 {
        return Err(Error::http(400, "Cookie 文本过大（上限 64 KiB）").with_code("invalid_credentials"));
    }
    Ok(util::cookie_value(trimmed))
}

/// 当前 v3.7.x 面板「添加账号」弹窗通过 GET /api/session/login/methods 读取动态登录方式元数据
/// （admin.action 的 auth.methods），随后以 { methodIndex, inputs } 调用 account.normalize。
pub fn auth_methods() -> Value {
    json!({
        "methods": [
            {
                "methodIndex": 0,
                "type": "api",
                "label": "Ashna 会话 Cookie",
                "browserMode": "none",
                "instructions": "先在浏览器打开并登录 https://app.ashna.ai ，按 F12 打开开发者工具 → Application（应用程序）→ Cookies → https://app.ashna.ai ，复制名为 ashna-web 的 Cookie 值粘贴到下方；也可以直接粘贴整条 Cookie 请求头（形如 ashna-web=...; ...）。",
                "prompts": [
                    {
                        "key": "cookie",
                        "type": "text",
                        "label": "ashna-web Cookie",
                        "placeholder": "粘贴 ashna-web 的值，或整条 Cookie 请求头",
                        "optional": false,
                        "secret": true
                    }
                ]
            }
        ]
    })
}

fn validated_cookie_candidate(text: &str) -> Result<String> {
    let candidate = parse_cookie_text(text)?;
    if util::valid_cookie_value(&candidate) {
        return Ok(candidate);
    }
    Err(Error::http(
        400,
        "ashna-web Cookie 格式无效：请粘贴 Cookie 的值（可打印字符、不含空格）或整条 Cookie 请求头（ashna-web=...）",
    )
    .with_code("invalid_credentials"))
}

fn extract_cookie_value(value: &Value) -> Result<String> {
    if let Some(text) = value.as_str() {
        return validated_cookie_candidate(text);
    }
    if !value.is_object() {
        return Err(Error::http(400, "Cookie 输入必须是文本或 JSON 对象").with_code("invalid_credentials"));
    }
    const KEYS: &[&str] = &[
        "cookie", "ashna-web", "ashnaCookie", "ashnaWeb", "token", "accessToken", "apiKey",
        "credential", "value", "input", "text", "key",
    ];
    let mut containers: Vec<&Value> = Vec::new();
    if value["inputs"].is_object() {
        containers.push(&value["inputs"]);
    }
    containers.push(value);
    for container in containers {
        for key in KEYS {
            if let Some(text) = container.get(*key).and_then(Value::as_str).filter(|t| !t.trim().is_empty()) {
                // 命中了明确的凭证字段但内容格式错误时必须直接报错，绝不能继续扫描把 provider 等元数据当 Cookie。
                return validated_cookie_candidate(text);
            }
        }
    }
    // 仅对表单 `inputs` 对象内的单一字符串字段做兜底（兼容任意 prompt key 名）；
    // payload 顶层绝不盲目兜底，因为顶层固定带有 provider: "ashna"，否则会把它误当 Cookie 发给上游。
    if let Some(map) = value["inputs"].as_object() {
        let strings: Vec<&str> = map.values().filter_map(Value::as_str).filter(|t| !t.trim().is_empty()).collect();
        if strings.len() == 1 {
            return validated_cookie_candidate(strings[0]);
        }
    }
    Err(Error::http(400, "未在输入中找到有效的 ashna-web Cookie：请填写 ashna-web Cookie 值或整条 Cookie 请求头")
        .with_code("invalid_credentials"))
}

pub(crate) fn cookie_from_params(params: &Value) -> Result<String> {
    let source = &params["source"];
    match source["kind"].as_str() {
        Some("manual") => extract_cookie_value(&source["payload"]),
        Some("file_text") => {
            let content = source["content"].as_str().unwrap_or("");
            parse_cookie_text(content)
        }
        _ => Err(Error::http(400, "请通过粘贴 ashna-web Cookie 或 Cookie 文本文件导入 Ashna 账号").with_code("invalid_credentials")),
    }
}

pub fn view(secret: &Value) -> Result<Value> {
    let session = Session::from_secret(secret)?;
    let tail: String = session
        .cookie
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let uid = if !session.user_id.is_empty() {
        session.user_id.clone()
    } else {
        format!("uid-{}", util::sha256_hex(session.cookie.as_bytes()).chars().take(12).collect::<String>())
    };
    let candidates = [secret["name"].as_str(), secret["displayName"].as_str(), secret["email"].as_str()];
    let mut name = String::new();
    for candidate in candidates.into_iter().flatten() {
        let cleaned = clean_label(candidate, &session.cookie, 80);
        if !cleaned.is_empty() {
            name = cleaned;
            break;
        }
    }
    if name.is_empty() {
        name = format!("Ashna 账号 · {tail}");
    }
    Ok(json!({
        "name": name,
        "uid": uid,
        "tokenTail": tail,
        "expiresAt": session.expires_at,
        "hasCookie": true,
        "hasToken": true,
        "canRefresh": true,
        "plan": "Free",
    }))
}

pub fn normalize(params: &Value) -> Result<Value> {
    let cookie = cookie_from_params(params)?;
    if !util::valid_cookie_value(&cookie) {
        return Err(Error::http(
            400,
            "ashna-web Cookie 格式无效：请粘贴 ashna-web 的值（可打印 ASCII、不含空格）或整条 Cookie 请求头",
        )
        .with_code("invalid_credentials"));
    }
    let info = verify_cookie(&cookie)?;
    let now = util::now_ms()?;
    let mut secret = json!({
        "cookie": info.cookie.as_str(),
        "userId": info.user_id.as_str(),
        "expiresAt": info.expires_at,
        "lastRefreshAt": now,
    });
    let display = clean_label(&info.name, &info.cookie, 80);
    if !display.is_empty() {
        secret["displayName"] = json!(display);
    }
    let email = clean_label(&info.email, &info.cookie, 200);
    if !email.is_empty() {
        secret["email"] = json!(email);
    }
    let custom_name = params["name"]
        .as_str()
        .or_else(|| params["source"]["payload"]["name"].as_str())
        .map(|text| clean_label(text, &info.cookie, 80))
        .filter(|text| !text.is_empty());
    if let Some(name) = custom_name {
        secret["name"] = json!(name);
    }
    let identity = identity_for_user(&info.user_id);
    let public = view(&secret)?;
    Ok(json!({ "identity": identity, "public": public, "secret": secret, "desktop": false }))
}

pub fn identity_rpc(params: &Value) -> Result<Value> {
    let secret = &params["secret"];
    let session = Session::from_secret(secret)?;
    if !session.user_id.is_empty() {
        return Ok(json!(identity_for_user(&session.user_id)));
    }
    let hash = util::sha256_hex(session.cookie.as_bytes());
    Ok(json!(format!("ashna-cred-{}", hash.chars().take(24).collect::<String>())))
}

fn due_for_renewal(session: &Session, now: i64, lead_ms: i64) -> bool {
    if session.expires_at > 0 && session.expires_at <= now.saturating_add(lead_ms.max(300_000)) {
        return true;
    }
    if session.last_refresh_at <= 0 {
        return true;
    }
    let interval = COOKIE_RENEW_INTERVAL_MS.saturating_sub(lead_ms.max(0));
    now.saturating_sub(session.last_refresh_at) >= interval.max(60_000)
}

pub fn token_expiring(params: &Value) -> Result<Value> {
    let session = Session::load()?;
    session.check()?;
    let now = util::now_ms()?;
    Ok(json!(due_for_renewal(&session, now, sdk::expiring_lead(params, 0))))
}

pub fn token_ensure(_params: &Value) -> Result<Value> {
    let session = Session::load()?;
    session.check()?;
    let now = util::now_ms()?;
    if !due_for_renewal(&session, now, 0) {
        return Ok(json!(session.cookie));
    }
    match refresh_with_lock() {
        Ok(cookie) => Ok(json!(cookie)),
        Err(error) => {
            // 后台滑窗续期的网络抖动不应阻断本来仍能使用的旧 JWE；确认失效类错误照常返回。
            match error.code.as_deref() {
                Some("relogin_required" | "refresh_unconfirmed" | "ashna_account_changed" | "aborted") => Err(error),
                _ => Ok(json!(session.cookie)),
            }
        }
    }
}

pub fn token_refresh(_params: &Value) -> Result<Value> {
    refresh_with_lock().map(|cookie| json!(cookie))
}

fn refresh_with_lock() -> Result<String> {
    let _lock = sdk::AccountLock::acquire()?;
    let record = sdk::account()?;
    let before_secret = record["secret"].clone();
    let mut session = Session::from_secret(&before_secret)?;
    session.record = Some(record);
    session.check()?;
    let expected_uid = session.user_id.clone();

    match probe_with_retry(&session.cookie)? {
        ProbeOutcome::Authenticated(info) => {
            if !expected_uid.is_empty() && info.user_id != expected_uid {
                return Err(Error::http(409, "Ashna Cookie 续期后的用户身份与原账号不一致，未写回凭据").with_code("ashna_account_changed"));
            }
            let now = util::now_ms()?;
            let mut new_secret = before_secret.clone();
            new_secret["cookie"] = json!(info.cookie.as_str());
            new_secret["userId"] = json!(info.user_id.as_str());
            new_secret["expiresAt"] = json!(info.expires_at);
            new_secret["lastRefreshAt"] = json!(now);
            let display = clean_label(&info.name, &info.cookie, 80);
            if !display.is_empty() {
                new_secret["displayName"] = json!(display);
            }
            let email = clean_label(&info.email, &info.cookie, 200);
            if !email.is_empty() {
                new_secret["email"] = json!(email);
            }
            let public = view(&new_secret)?;
            session.check()?;
            let outcome = sdk::host(
                "account.update",
                json!({ "expect": before_secret, "secret": new_secret, "public": public }),
            )?;
            if outcome["updated"] == true {
                return Ok(info.cookie);
            }
            // CAS 冲突：另一处并发刷新或重新登录已先写入新凭据，直接采用库中最新 Cookie。
            let latest = sdk::account()?;
            let latest_cookie = latest["secret"]["cookie"].as_str().unwrap_or("").to_string();
            if util::valid_cookie_value(&latest_cookie) {
                return Ok(latest_cookie);
            }
            Err(Error::http(409, "Ashna 凭据在刷新期间被并发修改，未覆盖").with_code("ashna_account_changed"))
        }
        ProbeOutcome::Unauthorized => {
            Err(relogin_error("Ashna 会话 Cookie 已失效（会话接口 HTTP 401）"))
        }
        ProbeOutcome::Empty => {
            let _ = sdk::sleep(300);
            match probe_with_retry(&session.cookie)? {
                ProbeOutcome::Authenticated(info) if expected_uid.is_empty() || info.user_id == expected_uid => {
                    let now = util::now_ms()?;
                    let mut new_secret = before_secret.clone();
                    new_secret["cookie"] = json!(info.cookie.as_str());
                    new_secret["userId"] = json!(info.user_id.as_str());
                    new_secret["expiresAt"] = json!(info.expires_at);
                    new_secret["lastRefreshAt"] = json!(now);
                    let public = view(&new_secret)?;
                    let outcome = sdk::host(
                        "account.update",
                        json!({ "expect": before_secret, "secret": new_secret, "public": public }),
                    )?;
                    if outcome["updated"] == true {
                        return Ok(info.cookie);
                    }
                    let latest = sdk::account()?;
                    let latest_cookie = latest["secret"]["cookie"].as_str().unwrap_or("").to_string();
                    if util::valid_cookie_value(&latest_cookie) {
                        return Ok(latest_cookie);
                    }
                    Err(Error::http(409, "Ashna 凭据在刷新期间被并发修改，未覆盖").with_code("ashna_account_changed"))
                }
                ProbeOutcome::Authenticated(_) => {
                    Err(Error::http(409, "Ashna 重试续期后的用户身份与原账号不一致，未写回凭据").with_code("ashna_account_changed"))
                }
                ProbeOutcome::Unauthorized => {
                    Err(relogin_error("Ashna 会话 Cookie 已失效（会话接口 HTTP 401）"))
                }
                ProbeOutcome::Empty => {
                    // 已知的 Ashna 偶发 `200 null` 现象：不把瞬时伪空响应误判为永久登出。
                    Err(Error::new("Ashna 会话接口连续两次返回空会话，本次续期结果未确认，将稍后重试")
                        .with_code("refresh_unconfirmed"))
                }
            }
        }
    }
}

const ACTIVE_PLAN_URL: &str = "https://app.ashna.ai/api/user-active-plan";

fn currency_code(value: &Value) -> String {
    let raw = value.as_str().unwrap_or("").trim();
    if !raw.is_empty() && raw.len() <= 8 && raw.chars().all(|c| c.is_ascii_alphanumeric()) {
        raw.to_ascii_uppercase()
    } else {
        "USD".to_string()
    }
}

fn currency_prefix(code: &str) -> String {
    match code {
        "USD" => "$".to_string(),
        "EUR" => "€".to_string(),
        "GBP" => "£".to_string(),
        "INR" => "₹".to_string(),
        "JPY" | "CNY" => "¥".to_string(),
        _ => format!("{code} "),
    }
}

pub fn round_credit(value: f64) -> f64 {
    (value * 10_000.0).round() / 10_000.0
}

pub fn format_credit_amount(amount: f64, currency: &str) -> String {
    let rounded = round_credit(amount);
    let formatted = if rounded.abs() >= 100.0 {
        format!("{rounded:.2}")
    } else {
        format!("{rounded:.4}")
    };
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    let clean = if trimmed == "-0" || trimmed.is_empty() { "0" } else { trimmed };
    format!("{}{clean}", currency_prefix(currency))
}

fn short_plan_name(raw: &str) -> String {
    let text = raw.trim();
    let stripped = if text.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("ashnaai ")) {
        text.get(8..).unwrap_or("").trim()
    } else {
        text
    };
    if stripped.is_empty() {
        "套餐额度".to_string()
    } else {
        util::redact(stripped, &[], 60)
    }
}

struct CreditPlan {
    label: String,
    full_label: String,
    plan_type: String,
    currency: String,
    remaining: f64,
    limit: Option<f64>,
    next_renewal_ms: Option<i64>,
}

fn plan_priority(plan_type: &str) -> u8 {
    match plan_type {
        "Paid" => 0,
        "InternalPaid" => 1,
        "TopUp" => 2,
        "Free" => 3,
        _ => 4,
    }
}

/// 将 `/api/user-active-plan` 响应转换为宿主 `usage.query` 报告（纯函数，可单测）。
/// 口径对齐 Ashna 前端：排除 `isQueued` 的未来套餐；任一非排队额度包 `userUsableCreditAmount > 0` 即未耗尽；
/// 主读数按主币种汇总 `userUsableCreditAmount`，各额度包独立成窗口展示重置倒计时。
pub fn build_usage_report(value: &Value) -> Result<Value> {
    if value["success"].as_bool() == Some(false) {
        return Err(Error::http(502, "Ashna 套餐额度接口返回失败状态（success=false）").with_code("ashna_usage_failed"));
    }
    let plans = value
        .pointer("/data/userActivePlans")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::http(502, "Ashna 套餐接口返回缺少 userActivePlans 数组").with_code("ashna_usage_invalid"))?;

    let mut active: Vec<CreditPlan> = Vec::new();
    let mut active_count_without_amount = 0usize;
    for item in plans {
        if !item.is_object() || item["isQueued"].as_bool().unwrap_or(false) {
            continue;
        }
        let Some(amount) = item["userUsableCreditAmount"].as_f64().filter(|n| n.is_finite()) else {
            active_count_without_amount += 1;
            continue;
        };
        let full_label = item["userFacingPlanName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| util::redact(s, &[], 80))
            .unwrap_or_else(|| "AshnaAI Plan".to_string());
        let label = short_plan_name(item["userFacingPlanName"].as_str().unwrap_or(&full_label));
        let plan_type = item["planType"].as_str().unwrap_or("").trim().to_string();
        let currency = currency_code(&item["userCurrency"]);
        let limit = item["creditRefillAmount"]
            .as_f64()
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(round_credit);
        let next_renewal_ms = item["nextRenewalDate"]
            .as_str()
            .and_then(util::parse_iso8601_ms)
            .filter(|ms| *ms > 0);
        active.push(CreditPlan {
            label,
            full_label,
            plan_type,
            currency,
            remaining: round_credit(amount),
            limit,
            next_renewal_ms,
        });
    }

    if active.is_empty() {
        if active_count_without_amount > 0 {
            return Err(Error::http(502, "Ashna 套餐接口未返回可解析的 userUsableCreditAmount 字段")
                .with_code("ashna_usage_invalid"));
        }
        return Ok(json!({
            "empty": true,
            "emptyText": "当前账号未查到生效中的套餐额度",
            "plan": "Unknown",
            "windows": [],
        }));
    }

    let chosen_idx = active
        .iter()
        .enumerate()
        .min_by_key(|(_, p)| plan_priority(&p.plan_type))
        .map(|(idx, _)| idx)
        .unwrap_or(0);
    let primary_currency = active[chosen_idx].currency.clone();
    let primary_label = active[chosen_idx].label.clone();
    let primary_full_label = active[chosen_idx].full_label.clone();

    let mut total_available = 0.0f64;
    let mut has_other_currency = false;
    let mut windows = Vec::new();
    for (idx, plan) in active.iter().enumerate() {
        if plan.currency == primary_currency {
            total_available += plan.remaining;
        } else {
            has_other_currency = true;
        }
        let shown_remaining = plan.remaining.max(0.0);
        let mut row = json!({
            "key": format!("ashna-plan-{idx}"),
            "label": plan.label,
            "unit": plan.currency,
            "remaining": round_credit(shown_remaining),
        });
        if let Some(limit) = plan.limit {
            let pct = ((shown_remaining / limit) * 10_000.0).round() / 100.0;
            row["limit"] = json!(limit);
            row["remainingPercent"] = json!(pct.clamp(0.0, 100.0));
            row["view"] = json!(format!(
                "{} / {}",
                format_credit_amount(shown_remaining, &plan.currency),
                format_credit_amount(limit, &plan.currency)
            ));
        } else {
            row["view"] = json!(format!("可用 {}", format_credit_amount(shown_remaining, &plan.currency)));
        }
        if let Some(reset_ms) = plan.next_renewal_ms {
            row["resetsAt"] = json!(reset_ms);
        }
        windows.push(row);
    }
    let total_available = round_credit(total_available.max(0.0));

    let mut report = json!({
        "plan": primary_label,
        "available": total_available,
        "balance": total_available,
        "unit": primary_currency,
        "unlimited": false,
        "subscription": { "planName": primary_full_label },
        "balanceView": format!("可用额度 {}", format_credit_amount(total_available, &primary_currency)),
        "windows": windows,
    });
    if has_other_currency {
        report["warnings"] = json!([format!(
            "部分额度包使用不同币种计价，主读数仅汇总 {primary_currency} 部分"
        )]);
    }
    Ok(report)
}

fn fetch_active_plan_once(cookie: &str) -> Result<Value> {
    let response = http::open_timeout("GET", ACTIVE_PLAN_URL, session_headers(cookie), None, 20_000)
        .map_err(|e| errors::network_error(&e, "Ashna 套餐额度查询"))?;
    let status = response.status;
    let raw = response
        .bytes(2 * 1024 * 1024)
        .map_err(|e| errors::network_error(&e, "Ashna 套餐额度读取"))?;
    if !(200..300).contains(&status) {
        return Err(errors::upstream_error(status, &raw, "Ashna 套餐额度查询", &[cookie]));
    }
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, "Ashna 套餐额度接口返回非 JSON 内容").with_code("ashna_usage_invalid"))?;
    if value["success"].as_bool() == Some(false) {
        let detail = errors::body_message(&value, "success=false");
        return Err(Error::http(502, format!("Ashna 套餐额度查询失败：{detail}")).with_code("ashna_usage_failed"));
    }
    Ok(value)
}

pub fn usage_query(_params: &Value) -> Result<Value> {
    let session = Session::load()?;
    session.check()?;
    // 401 立即返回（由宿主 query_usage_with_adapter 走 token.refresh 后同账号重试一次）；
    // 网络抖动/5xx/429 在插件内间隔 300ms 重试一次。
    let value = match fetch_active_plan_once(&session.cookie) {
        Ok(v) => v,
        Err(error) if is_transient_probe_error(&error) => {
            let _ = sdk::sleep(300);
            fetch_active_plan_once(&session.cookie)?
        }
        Err(error) => return Err(error),
    };
    session.check()?;
    build_usage_report(&value)
}
