use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

pub const MAX_COOKIE_LEN: usize = 16 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 24 位小写十六进制 ObjectId；给定 seed 时按 SHA-256 前 24 位稳定派生。
pub fn object_id_from_seed(seed: &str) -> String {
    sha256_hex(seed.as_bytes()).chars().take(24).collect()
}

pub fn now_ms() -> Result<i64> {
    sdk::host("clock.now", Value::Null)?
        .as_i64()
        .filter(|value| *value > 0)
        .ok_or_else(|| Error::http(503, "主程序没有提供有效时钟").with_code("clock_unavailable"))
}

pub fn random_hex(byte_len: usize) -> Result<String> {
    if byte_len == 0 || byte_len > 64 {
        return Err(Error::new("随机字节长度无效"));
    }
    let value = sdk::host("random.bytes", json!({ "length": byte_len }))?;
    let encoded = value.as_str().unwrap_or("");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| Error::http(503, "主程序随机数据编码无效"))?;
    if bytes.len() != byte_len {
        return Err(Error::http(503, "主程序随机数据长度无效"));
    }
    let mut out = String::with_capacity(byte_len * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

pub fn new_object_id() -> Result<String> {
    random_hex(12)
}

/// 从 `ashna-web` 裸值或整条 Cookie 请求头中提取裸值。
/// 规则与原 magpie-ashna 一致：拒绝把其它 `foo=bar` 键值误当成会话 Cookie。
pub fn cookie_value(input: &str) -> String {
    let trimmed = input.trim();
    let text = if trimmed.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("cookie:")) {
        trimmed.get(7..).unwrap_or("").trim()
    } else {
        trimmed
    };
    if text.is_empty() {
        return String::new();
    }
    for segment in text.split(';') {
        let part = segment.trim();
        if let Some(rest) = part.strip_prefix("ashna-web=") {
            return rest.trim().trim_matches(['"', '\'']).to_string();
        }
    }
    if text.contains('=') && !text.starts_with("eyJ") {
        return String::new();
    }
    text.trim_matches(['"', '\'']).trim().to_string()
}

pub fn valid_cookie_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_COOKIE_LEN
        && !matches!(value, "null" | "undefined")
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// 字符串内容或 content parts 数组中的纯文本拼接（不做角色/附件校验，校验在 prompt 模块完成）。
pub fn text_of(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => {
            let mut out: Vec<&str> = Vec::new();
            for part in parts {
                if let Some(text) = part.as_str() {
                    out.push(text);
                } else if matches!(
                    part["type"].as_str(),
                    Some("text" | "input_text" | "output_text") | None
                ) {
                    if let Some(text) = part["text"].as_str() {
                        out.push(text);
                    }
                }
            }
            out.join("\n")
        }
        _ => String::new(),
    }
}

pub fn redact(input: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut text = input.to_string();
    for secret in secrets {
        if secret.len() >= 4 {
            text = text.replace(secret, "[已隐藏]");
        }
    }
    let cleaned: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    cleaned.chars().take(max_chars).collect()
}

/// 解析 ISO-8601 UTC/带偏移时间戳为毫秒（纯计算，不依赖时区数据库）。
pub fn parse_iso8601_ms(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let digit = |at: usize| -> Option<i64> {
        bytes.get(at).filter(|b| b.is_ascii_digit()).map(|b| (b - b'0') as i64)
    };
    let two = |at: usize| -> Option<i64> { Some(digit(at)? * 10 + digit(at + 1)?) };
    let year = two(0)? * 100 + two(2)?;
    let month = two(5)?;
    let day = two(8)?;
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let hour = two(11)?;
    let minute = two(14)?;
    let second = two(17)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut millis = 0_i64;
    let mut cursor = 19;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let frac = &input[start..cursor];
        let mut scale: i64 = 1;
        for ch in frac.chars().take(3) {
            millis = millis * 10 + ch.to_digit(10)? as i64;
            scale *= 10;
        }
        while scale < 1000 {
            millis *= 10;
            scale *= 10;
        }
    }
    let offset_secs: i64 = match bytes.get(cursor).copied() {
        Some(b'Z' | b'z') if cursor + 1 == bytes.len() => 0,
        Some(sign_byte @ (b'+' | b'-'))
            if cursor + 6 == bytes.len() && bytes.get(cursor + 3) == Some(&b':') =>
        {
            let oh = two(cursor + 1)?;
            let om = two(cursor + 4)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let total = oh * 3600 + om * 60;
            if sign_byte == b'+' { -total } else { total }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day)?;
    let local_ms = (days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000 + millis;
    local_ms.checked_add(offset_secs * 1_000)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    // Howard Hinnant 的公历转天数算法；月份先平移到以 3 月为年起点的历法。
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_prime = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}
