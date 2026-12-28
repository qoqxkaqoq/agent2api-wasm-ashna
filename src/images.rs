use agent2api_wasm_sdk::{self as sdk, http, images::Resource, json, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::account::{Session, UA, WEB_ORIGIN, API_ORIGIN};
use crate::{errors, util};

pub const MAX_IMAGES: usize = 5;
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_IMAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_BASE64_CHARS: usize = (MAX_IMAGE_BYTES / 3 + 2) * 4 + 1024;

const UPLOAD_INTENT_URL: &str = "https://app.ashna.ai/api/files/upload/client";
const CONVERT_IMAGE_URL: &str = "https://app.ashna.ai/api/convert-image";

#[derive(Debug, Clone, Copy)]
pub enum RawImage<'a> {
    Inline { hint: &'a str, encoded: &'a str },
    Inbound { id: &'a str, size: usize, hint: &'a str },
    Url { url: &'a str },
}

pub fn canonical_mime(value: &str) -> Option<&'static str> {
    let base = value.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        "image/svg+xml" => Some("image/svg+xml"),
        "image/avif" => Some("image/avif"),
        "image/bmp" => Some("image/bmp"),
        _ => None,
    }
}

pub fn sniff_mime(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if head.len() >= 12 && head.get(0..4) == Some(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        return Some("image/webp");
    }
    if head.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if head.len() >= 12
        && head.get(4..8) == Some(b"ftyp")
        && matches!(head.get(8..12), Some(b"avif" | b"avis"))
    {
        return Some("image/avif");
    }
    let body = if head.get(..3) == Some(&[0xEF, 0xBB, 0xBF][..]) {
        head.get(3..).unwrap_or(head)
    } else {
        head
    };
    let text = std::str::from_utf8(body.trim_ascii()).ok()?;
    let lower = text.chars().take(2048).collect::<String>().to_ascii_lowercase();
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        return Some("image/svg+xml");
    }
    None
}

fn sniff_or_hint(head: &[u8], hint: &str) -> Result<&'static str> {
    if let Some(actual) = sniff_mime(head) {
        return Ok(actual);
    }
    let _ = hint;
    Err(Error::http(400, "图片内容不是可识别的 PNG/JPEG/WebP/GIF/SVG/AVIF/BMP 格式，已拒绝上传")
        .with_code("ashna_image_format"))
}

fn extension_for(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/avif" => "avif",
        "image/bmp" => "bmp",
        "image/svg+xml" => "svg",
        _ => "img",
    }
}

fn bad_request(message: impl Into<String>, code: &str) -> Error {
    Error::http(400, message).with_code(code)
}

fn is_valid_blob_id(id: &str) -> bool {
    id.len() == 37
        && id.starts_with("blob_")
        && id.as_bytes()[5..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// 公网图片 URL 语法预检（仅 HTTPS 默认 443，无凭据、片段、反斜杠或空白；实际 DNS/IP 由宿主 fetch_public 校验）。
pub fn validate_public_url(raw: &str) -> Result<&str> {
    let value = raw.trim();
    if value.is_empty() || value.len() > 8192 {
        return Err(bad_request("公网图片 URL 为空或超过长度限制", "invalid_image_url"));
    }
    if !value.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Err(bad_request("公网图片 URL 仅支持 https://（WASM 沙箱不接受 http:// 或本地路径）", "invalid_image_url"));
    }
    if value.chars().any(|ch| ch.is_control() || ch.is_whitespace()) || value.contains(['\\', '#']) {
        return Err(bad_request("公网图片 URL 不能包含空白、控制字符、反斜杠或 # 片段", "invalid_image_url"));
    }
    let authority = value.get(8..).unwrap_or("").split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(bad_request("公网图片 URL 主机为空或包含登录凭据", "invalid_image_url"));
    }
    let port: Option<&str> = if authority.starts_with('[') {
        let end = authority.find(']').filter(|end| *end > 1)
            .ok_or_else(|| bad_request("公网图片 URL IPv6 主机格式无效", "invalid_image_url"))?;
        let suffix = authority.get(end + 1..).unwrap_or("");
        if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(|| bad_request("公网图片 URL 端口格式无效", "invalid_image_url"))?)
        }
    } else {
        authority.rsplit_once(':').map(|(_, port)| port)
    };
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok() != Some(443) {
            return Err(bad_request("公网图片 URL 仅支持 HTTPS 443 端口", "invalid_image_url"));
        }
    }
    Ok(value)
}

fn parse_data_url(raw: &str) -> Result<(&'static str, &str)> {
    if !raw.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:")) {
        return Err(bad_request("不是有效的 data: URL", "invalid_image_data_url"));
    }
    let rest = raw.get(5..).unwrap_or("");
    let (meta, payload) = rest.split_once(',')
        .ok_or_else(|| bad_request("图片 data URL 缺少逗号分隔符", "invalid_image_data_url"))?;
    let mut fields = meta.split(';');
    let mime_raw = fields.next().unwrap_or("");
    let mime = canonical_mime(mime_raw)
        .ok_or_else(|| bad_request("图片 data URL 的 MIME 类型不受支持", "invalid_image_mime"))?;
    let mut has_base64 = false;
    for param in fields {
        let trimmed = param.trim();
        if trimmed.eq_ignore_ascii_case("base64") {
            has_base64 = true;
        } else if trimmed.is_empty() || trimmed.contains('=') {
            continue;
        } else {
            return Err(bad_request("图片 data URL 包含无法识别的参数，仅支持 ;base64", "invalid_image_data_url"));
        }
    }
    if !has_base64 {
        return Err(bad_request("图片 data URL 须使用 ;base64 编码", "invalid_image_data_url"));
    }
    if payload.is_empty() || payload.len() > MAX_BASE64_CHARS {
        return Err(bad_request("单张图片 base64 为空或超过 8 MiB 解码上限", "image_too_large"));
    }
    Ok((mime, payload))
}

fn decode_inline(hint: &str, encoded: &str) -> Result<(Vec<u8>, &'static str, String)> {
    let _ = hint;
    let cleaned_storage;
    let input_bytes: &[u8] = if encoded.bytes().any(|b| b.is_ascii_whitespace()) {
        let cleaned: Vec<u8> = encoded.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if cleaned.is_empty() || cleaned.len() > MAX_BASE64_CHARS {
            return Err(bad_request("图片 base64 为空或超过大小上限", "image_too_large"));
        }
        cleaned_storage = cleaned;
        &cleaned_storage
    } else {
        encoded.as_bytes()
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(input_bytes)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(input_bytes))
        .map_err(|_| bad_request("图片 base64 编码无效", "invalid_image_base64"))?;
    if bytes.is_empty() || bytes.len() > MAX_IMAGE_BYTES {
        return Err(bad_request("单张图片解码后为空或超过 8 MiB 上限", "image_too_large"));
    }
    let mime = sniff_or_hint(&bytes, hint)?;
    let sha = util::sha256_hex(&bytes);
    Ok((bytes, mime, sha))
}

fn image_source_from_str<'a>(raw: &'a str, hint: &str) -> Result<RawImage<'a>> {
    let trimmed = raw.trim();
    if trimmed.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:")) {
        let (mime, encoded) = parse_data_url(trimmed)?;
        return Ok(RawImage::Inline { hint: mime, encoded });
    }
    let url = validate_public_url(trimmed)?;
    let _ = hint;
    Ok(RawImage::Url { url })
}

fn image_source_from_part<'a>(part: &'a Value) -> Result<RawImage<'a>> {
    let hint = part["media_type"].as_str()
        .or_else(|| part["mime_type"].as_str())
        .or_else(|| part["mediaType"].as_str())
        .unwrap_or("");
    match part["type"].as_str() {
        Some("image_url" | "input_image") => {
            let field = part.get("image_url").unwrap_or(&Value::Null);
            let url = field.as_str()
                .or_else(|| field["url"].as_str())
                .or_else(|| part["url"].as_str())
                .ok_or_else(|| bad_request("图片块缺少 image_url / url 地址", "invalid_image_block"))?;
            image_source_from_str(url, hint)
        }
        Some("image") => {
            let source = &part["source"];
            match source["type"].as_str() {
                Some("base64") => {
                    let data = source["data"].as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| bad_request("Anthropic base64 图片缺少 data 字段", "invalid_image_block"))?;
                    let declared = source["media_type"].as_str().unwrap_or(hint);
                    let canonical = canonical_mime(declared).unwrap_or("image/png");
                    if data.len() > MAX_BASE64_CHARS {
                        return Err(bad_request("单张图片 base64 超过 8 MiB 解码上限", "image_too_large"));
                    }
                    Ok(RawImage::Inline { hint: canonical, encoded: data })
                }
                Some("url") => {
                    let url = source["url"].as_str()
                        .ok_or_else(|| bad_request("Anthropic url 图片缺少 source.url", "invalid_image_block"))?;
                    image_source_from_str(url, hint)
                }
                _ => {
                    if let Some(url) = part["url"].as_str() {
                        image_source_from_str(url, hint)
                    } else if let Some(data) = part["data"].as_str() {
                        image_source_from_str(data, hint)
                    } else {
                        Err(bad_request("不支持的 image source 类型（仅支持 base64 或 https URL）", "invalid_image_block"))
                    }
                }
            }
        }
        Some("image_resource") => {
            let fields = part.as_object().filter(|obj| {
                ["type", "resource", "mime", "size"].iter().all(|k| obj.contains_key(*k))
            }).ok_or_else(|| bad_request("宿主入场图片块字段格式无效", "invalid_image_resource"))?;
            let id = fields["resource"].as_str().filter(|id| is_valid_blob_id(id))
                .ok_or_else(|| bad_request("宿主入场图片资源标识无效", "invalid_image_resource"))?;
            let declared = fields["mime"].as_str().unwrap_or("");
            let mime = canonical_mime(declared)
                .filter(|m| matches!(*m, "image/png" | "image/jpeg" | "image/webp" | "image/gif"))
                .ok_or_else(|| bad_request("宿主入场图片类型无效", "invalid_image_resource"))?;
            let size = fields["size"].as_u64()
                .filter(|n| *n > 0 && *n <= MAX_IMAGE_BYTES as u64)
                .ok_or_else(|| bad_request("宿主入场图片大小无效或超过单图 8 MiB 上限", "image_too_large"))? as usize;
            Ok(RawImage::Inbound { id, size, hint: mime })
        }
        _ => Err(bad_request("无法识别的图片内容块", "invalid_image_block")),
    }
}

/// 统一解析一条消息的文本与图片引用，并对非图片附件/工具块做显式拒绝（绝不静默丢弃）。
pub fn analyze_content<'a>(content: &'a Value, role: &str) -> Result<(String, Vec<RawImage<'a>>)> {
    match content {
        Value::Null => Ok((String::new(), Vec::new())),
        Value::String(text) => Ok((text.clone(), Vec::new())),
        Value::Array(parts) => {
            let mut texts: Vec<String> = Vec::new();
            let mut images: Vec<RawImage<'a>> = Vec::new();
            for part in parts {
                if let Some(text) = part.as_str() {
                    texts.push(text.to_string());
                    continue;
                }
                if !part.is_object() {
                    return Err(bad_request("消息内容块必须是字符串或对象", "invalid_message_part"));
                }
                let kind = part["type"].as_str();
                match kind {
                    Some("text" | "input_text" | "output_text") | None => {
                        if let Some(text) = part["text"].as_str() {
                            texts.push(text.to_string());
                        } else if kind.is_some() {
                            return Err(bad_request("文本内容块缺少 text 字符串字段", "invalid_message_part"));
                        } else {
                            return Err(bad_request("消息包含无法识别的内容块对象", "invalid_message_part"));
                        }
                    }
                    Some("image_url" | "input_image" | "image" | "image_resource") => {
                        if role != "user" {
                            return Err(bad_request("只有 user 角色的消息可以携带图片", "ashna_images_role"));
                        }
                        images.push(image_source_from_part(part)?);
                    }
                    Some("file") => {
                        if role != "user" {
                            return Err(bad_request("只有 user 角色的 file 图片消息允许出现在 user 角色下", "ashna_images_role"));
                        }
                        let candidate = part.get("file").filter(|v| v.is_object())
                            .and_then(|f| f.get("data").or_else(|| f.get("url")).and_then(Value::as_str))
                            .or_else(|| part["data"].as_str())
                            .or_else(|| part["file_data"].as_str())
                            .or_else(|| part["url"].as_str());
                        let Some(raw) = candidate else {
                            return Err(bad_request("file 附件缺少内联 data URL；Ashna 插件仅支持图片附件，不支持 PDF/文档附件", "unsupported_parameter"));
                        };
                        if !raw.get(..11).is_some_and(|p| p.eq_ignore_ascii_case("data:image/")) {
                            return Err(bad_request("仅支持图片类型 data URL 附件（不支持 PDF/文本/二进制文件附件）", "unsupported_parameter"));
                        }
                        images.push(image_source_from_str(raw, part["mime_type"].as_str().unwrap_or(""))?);
                    }
                    Some(other) => {
                        let safe: String = other.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(40).collect();
                        return Err(bad_request(
                            format!("Ashna 插件不支持内容块类型「{safe}」（不静默丢弃附件、工具调用或音频块）"),
                            "unsupported_parameter",
                        ));
                    }
                }
            }
            Ok((texts.join("\n"), images))
        }
        _ => Err(bad_request("消息 content 必须是字符串、数组或 null", "invalid_message_content")),
    }
}

fn sha256_stream_and_sniff(id: &str, expected_size: usize, hint: &str) -> Result<(&'static str, String)> {
    let view = Resource { id: id.to_string() };
    let mut hasher = Sha256::new();
    let mut offset = 0_usize;
    let mut mime: Option<&'static str> = None;
    while offset < expected_size {
        let chunk = view.read(offset)?;
        if chunk.is_empty() {
            return Err(bad_request("图片资源读取提前结束，字节数与声明不一致", "invalid_image_resource"));
        }
        if mime.is_none() {
            mime = Some(sniff_or_hint(&chunk, hint)?);
        }
        hasher.update(&chunk);
        offset = offset.saturating_add(chunk.len());
        if offset > expected_size {
            return Err(bad_request("图片资源实际字节数超出声明大小", "invalid_image_resource"));
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok((mime.unwrap_or("image/png"), hex))
}

struct SealedBlob {
    id: String,
    size: usize,
    mime: &'static str,
    sha256: String,
    owned: bool,
}

impl Drop for SealedBlob {
    fn drop(&mut self) {
        if self.owned {
            let _ = sdk::host("resource.remove", json!({ "id": self.id.as_str() }));
        }
    }
}

fn materialize(raw: &RawImage<'_>) -> Result<SealedBlob> {
    match *raw {
        RawImage::Inbound { id, size, hint } => {
            if !is_valid_blob_id(id) || size == 0 || size > MAX_IMAGE_BYTES {
                return Err(bad_request("宿主入场图片参数无效或超过 8 MiB", "invalid_image_resource"));
            }
            let sealed = sdk::host("resource.seal", json!({ "id": id }))?;
            if sealed["size"].as_u64() != u64::try_from(size).ok() {
                return Err(bad_request("宿主入场图片大小与资源实际大小不一致", "invalid_image_resource"));
            }
            let (mime, sha) = sha256_stream_and_sniff(id, size, hint)?;
            Ok(SealedBlob { id: id.to_string(), size, mime, sha256: sha, owned: false })
        }
        RawImage::Url { url } => {
            validate_public_url(url)?;
            let resource = Resource::fetch_public(url).map_err(|e| {
                errors::network_error(&e, "公网图片下载（仅支持 HTTPS 的 PNG/JPEG/WebP，GIF 请改用 base64）")
            })?;
            let mut blob = SealedBlob { id: resource.id, size: 0, mime: "image/png", sha256: String::new(), owned: true };
            let sealed = sdk::host("resource.seal", json!({ "id": blob.id.as_str() }))?;
            let size = sealed["size"].as_u64().unwrap_or(0);
            if size == 0 || size > MAX_IMAGE_BYTES as u64 {
                return Err(bad_request("公网图片为空或超过单图 8 MiB 上限", "image_too_large"));
            }
            let size_usize = usize::try_from(size).map_err(|_| bad_request("公网图片大小溢出", "image_too_large"))?;
            let (mime, sha) = sha256_stream_and_sniff(&blob.id, size_usize, "image/png")?;
            blob.size = size_usize;
            blob.mime = mime;
            blob.sha256 = sha;
            Ok(blob)
        }
        RawImage::Inline { hint, encoded } => {
            let (bytes, mime, sha) = decode_inline(hint, encoded)?;
            let size = bytes.len();
            let resource = Resource::create("application/octet-stream").map_err(|e| {
                Error::http(500, format!("创建图片上传资源失败：{}", e.message)).with_code("ashna_resource_create")
            })?;
            let blob = SealedBlob { id: resource.id, size, mime, sha256: sha, owned: true };
            let view = Resource { id: blob.id.clone() };
            view.append(&bytes)?;
            let sealed = view.seal()?;
            if sealed["size"].as_u64() != u64::try_from(size).ok() {
                return Err(Error::http(500, "图片资源封存后大小不一致，已中止上传").with_code("ashna_resource_seal"));
            }
            drop(bytes);
            Ok(blob)
        }
    }
}

/// 提取 URL 的精确裸 origin（https://host[:port]，不含路径、query 或用户信息）。
pub fn origin_of(url: &str) -> Option<String> {
    if !url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return None;
    }
    let rest = url.get(8..)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end)?.trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('*')
        || authority.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let suffix = authority.get(close + 1..).unwrap_or("");
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':')?;
            port.parse::<u16>().ok().filter(|p| *p > 0)?;
            if port == "443" {
                return Some(format!("https://{}", authority.get(..close + 1)?.to_ascii_lowercase()));
            }
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || port.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
            return None;
        }
        if port == "443" {
            return Some(format!("https://{}", host.to_ascii_lowercase()));
        }
    }
    Some(format!("https://{}", authority.to_ascii_lowercase()))
}

pub fn merge_extra_origins(extra: Option<&str>) -> Vec<String> {
    let mut list = vec![WEB_ORIGIN.to_string(), API_ORIGIN.to_string()];
    if let Some(text) = extra {
        for item in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            if let Some(origin) = origin_of(item) {
                if !list.contains(&origin) {
                    list.push(origin);
                }
            }
        }
    }
    list
}

pub fn allowed_upload_origins() -> Vec<String> {
    merge_extra_origins(option_env!("ASHNA_EXTRA_ORIGINS"))
}

/// 过滤 S3 预签名 PUT 的上传头：绝不携带 Cookie / Authorization / Host 等敏感或宿主管理头。
pub fn filter_upload_headers(raw: &Value, default_mime: &str) -> Value {
    // 与原项目 `upload.uploadHeaders ?? { "content-type": mediaType }` 一致：
    // uploadHeaders 为对象时严格使用服务端给的签名头（不额外注入 Content-Type），仅缺失时补默认类型。
    let Some(map) = raw.as_object() else {
        return json!({ "content-type": default_mime });
    };
    let mut out = serde_json::Map::new();
    for (key, value) in map {
        let lower = key.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "cookie" | "authorization" | "proxy-authorization" | "host" | "content-length" | "origin" | "referer"
        ) || key.is_empty()
            || key.len() > 128
            || key.chars().any(|c| c.is_control())
        {
            continue;
        }
        if let Some(text) = value.as_str() {
            if !text.is_empty() && text.len() <= 8192 && !text.chars().any(char::is_control) {
                out.insert(key.clone(), json!(text));
                if out.len() >= 32 {
                    break;
                }
            }
        }
    }
    Value::Object(out)
}

fn safe_owner(user_id: &str) -> String {
    let cleaned: String = user_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(64)
        .collect();
    if cleaned.is_empty() { "user".to_string() } else { cleaned }
}

fn file_part(url: &str, filename: &str, mime: &str, size: usize, file_key: &str) -> Value {
    json!({
        "type": "file",
        "url": url,
        "name": filename,
        "filename": filename,
        "mediaType": mime,
        "providerMetadata": {
            "metadata": {
                "size": size,
                "isUploaded": true,
                "error": false,
                "progress": 100,
                "embeddingProcessed": false,
                "embeddingStatus": "completed",
                "fileKey": file_key,
            }
        }
    })
}

fn is_fatal_host_code(err: &Error) -> bool {
    matches!(err.code.as_deref(), Some("aborted" | "plugin_unavailable" | "plugin_resource_limit"))
}

/// Path A：原生预签名 URL PUT（仅当目标 origin 在精确白名单内，绝不发送 Cookie）。
fn try_presigned_put(
    session: &Session,
    blob: &SealedBlob,
    upload: &Value,
    filename: &str,
) -> std::result::Result<Value, String> {
    let upload_url = upload["uploadUrl"].as_str().unwrap_or("");
    let public_url = upload["url"].as_str().unwrap_or("");
    let Some(origin) = origin_of(upload_url) else {
        return Err("上传接口未返回合法的 https uploadUrl".to_string());
    };
    if public_url.is_empty() || !public_url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Err("上传接口未返回 https 存储 URL".to_string());
    }
    if let Some(returned_key) = upload["fileKey"].as_str().filter(|s| !s.is_empty()) {
        if returned_key != blob.sha256 {
            return Err("上传接口返回的 fileKey 与本地 SHA-256 不一致".to_string());
        }
    }
    let allowed = allowed_upload_origins();
    if !allowed.contains(&origin) {
        return Err(format!("预签名存储来源 {origin} 未在插件精确 origins 白名单内"));
    }
    session.check().map_err(|e| format!("ACCOUNT_ABORT:{}", e.message))?;
    let headers = filter_upload_headers(&upload["uploadHeaders"], blob.mime);
    match http::open_resource_timeout("PUT", upload_url, headers, &blob.id, 120_000) {
        Ok(response) => {
            let status = response.status;
            let _ = response.bytes(256 * 1024);
            if (200..300).contains(&status) {
                let file_key = upload["fileKey"].as_str().filter(|s| !s.is_empty()).unwrap_or(&blob.sha256);
                Ok(file_part(public_url, filename, blob.mime, blob.size, file_key))
            } else {
                Err(format!("原生对象存储 PUT 返回 HTTP {status}（origin: {origin}）"))
            }
        }
        Err(error) if is_fatal_host_code(&error) => {
            Err(format!("ACCOUNT_ABORT:{}", errors::network_error(&error, "对象存储上传").message))
        }
        Err(error) => {
            let safe = errors::network_error(&error, "原生对象存储 PUT");
            Err(format!("{}（origin: {origin}）", safe.message))
        }
    }
}

/// Path B：同源 `/api/convert-image` multipart 回退（不经预签名 S3 域名白名单）。
fn upload_via_convert_image(session: &Session, blob: &SealedBlob, filename: &str, chat_id: &str) -> Result<Value> {
    session.check()?;
    let owner = safe_owner(&session.user_id);
    let fields = json!({ "filePathPrefix": format!("chat/user/{owner}/{chat_id}") });
    let headers = json!({
        "Accept": "application/json",
        "Cookie": session.cookie_header(),
        "Origin": WEB_ORIGIN,
        "Referer": format!("{WEB_ORIGIN}/"),
        "User-Agent": UA,
    });
    let files = vec![json!({
        "field": "file",
        "resource": blob.id.as_str(),
        "filename": filename,
        "content_type": blob.mime,
    })];
    let response = http::multipart_timeout("POST", CONVERT_IMAGE_URL, headers, fields, files, 120_000)
        .map_err(|e| errors::network_error(&e, "同源 convert-image 上传回退"))?;
    let status = response.status;
    let raw = response.bytes(4 * 1024 * 1024).unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(errors::upstream_error(status, &raw, "同源 convert-image 上传回退", &[&session.cookie]));
    }
    let body: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, "同源 convert-image 上传未返回有效 JSON").with_code("ashna_upload_response"))?;
    let data = if body["data"].is_object() { &body["data"] } else { &body };
    let url = body["url"].as_str().or_else(|| data["url"].as_str()).unwrap_or("");
    if !url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Err(Error::http(502, "同源 convert-image 上传响应缺少 https url").with_code("ashna_upload_response"));
    }
    let returned_key = body["fileKey"].as_str().or_else(|| data["fileKey"].as_str()).unwrap_or("");
    let file_key = if returned_key.len() == 64 && returned_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        returned_key.to_string()
    } else {
        blob.sha256.clone()
    };
    let out_mime = body["contentType"].as_str()
        .or_else(|| body["mediaType"].as_str())
        .or_else(|| data["contentType"].as_str())
        .and_then(canonical_mime)
        .unwrap_or(blob.mime);
    let size = body["size"].as_u64()
        .or_else(|| body["byteLength"].as_u64())
        .or_else(|| data["size"].as_u64())
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(blob.size);
    Ok(file_part(url, filename, out_mime, size, &file_key))
}

fn upload_one(session: &Session, raw: &RawImage<'_>, chat_id: &str) -> Result<Value> {
    let blob = materialize(raw)?;
    let filename = format!("image.{}", extension_for(blob.mime));
    let owner = safe_owner(&session.user_id);
    session.check()?;

    let intent_body = json!({
        "pathname": format!("chat/user/{owner}/{chat_id}/{filename}"),
        "contentType": blob.mime,
        "byteLength": blob.size,
        "prefix": "chat-uploads",
        "fileKey": blob.sha256,
        "fileRetentionCategory": "chatUpload",
    });
    let intent_headers = json!({
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Cookie": session.cookie_header(),
        "Origin": WEB_ORIGIN,
        "Referer": format!("{WEB_ORIGIN}/"),
        "User-Agent": UA,
    });

    let mut bare_origin_hint = String::new();
    let path_a_reason: String = match http::open_timeout("POST", UPLOAD_INTENT_URL, intent_headers, Some(&intent_body), 60_000) {
        Ok(response) => {
            let status = response.status;
            let raw_body = response.bytes(2 * 1024 * 1024).unwrap_or_default();
            if status == 401 {
                return Err(errors::upstream_error(401, &raw_body, "图片上传登记", &[&session.cookie]));
            }
            if (200..300).contains(&status) {
                match serde_json::from_slice::<Value>(&raw_body) {
                    Ok(upload) => {
                        if let Some(url) = upload["uploadUrl"].as_str() {
                            bare_origin_hint = origin_of(url).unwrap_or_default();
                        }
                        match try_presigned_put(session, &blob, &upload, &filename) {
                            Ok(part) => return Ok(part),
                            Err(reason) if reason.starts_with("ACCOUNT_ABORT:") => {
                                let msg = reason.trim_start_matches("ACCOUNT_ABORT:").to_string();
                                session.check()?;
                                return Err(Error::http(409, msg).with_code("ashna_account_changed"));
                            }
                            Err(reason) => reason,
                        }
                    }
                    Err(_) => "上传登记接口返回非 JSON 响应".to_string(),
                }
            } else {
                format!("上传登记接口返回 HTTP {status}")
            }
        }
        Err(error) => {
            if is_fatal_host_code(&error) {
                return Err(errors::network_error(&error, "图片上传登记"));
            }
            errors::network_error(&error, "图片上传登记").message
        }
    };

    match upload_via_convert_image(session, &blob, &filename, chat_id) {
        Ok(part) => Ok(part),
        Err(fallback_error) => {
            let hint = if bare_origin_hint.is_empty() {
                String::new()
            } else {
                format!("；如需启用原生 S3 直传，可将精确来源 {bare_origin_hint} 加入构建环境变量 ASHNA_EXTRA_ORIGINS 后重新构建")
            };
            let status = fallback_error.status.filter(|s| (400..600).contains(s)).unwrap_or(502);
            let code = fallback_error.code.clone().unwrap_or_else(|| "ashna_upload_failed".to_string());
            Err(Error::http(
                status,
                format!(
                    "图片上传失败（原生通道：{}；同源备用通道：{}）{hint}",
                    session.redact(&path_a_reason),
                    session.redact(&fallback_error.message)
                ),
            )
            .with_code(code))
        }
    }
}

pub fn upload_images(refs: &[RawImage<'_>], session: &Session, chat_id: &str) -> Result<Vec<Value>> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    if refs.len() > MAX_IMAGES {
        return Err(bad_request(
            format!("每次请求最多支持 {MAX_IMAGES} 张图片（当前 {} 张），请减少图片数量", refs.len()),
            "ashna_too_many_images",
        ));
    }
    let mut parts = Vec::with_capacity(refs.len());
    let mut total_bytes = 0_usize;
    // 逐张处理并立即释放本插件创建的临时资源，控制宿主资源池与 WASM 内存峰值。
    for raw in refs {
        session.check()?;
        let part = upload_one(session, raw, chat_id)?;
        total_bytes = total_bytes.saturating_add(part["providerMetadata"]["metadata"]["size"].as_u64().unwrap_or(0) as usize);
        if total_bytes > MAX_TOTAL_IMAGE_BYTES {
            return Err(bad_request("单次请求图片总大小超过 32 MiB 上限，请减少图片", "image_too_large"));
        }
        parts.push(part);
    }
    Ok(parts)
}
