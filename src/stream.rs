use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account::Session;
use crate::{errors, util};

const MAX_STREAM_TEXT_BYTES: usize = 8 * 1024 * 1024;

pub fn finish_reason_of(raw: Option<&str>) -> &'static str {
    match raw {
        Some("length") => "length",
        Some("content-filter" | "content_filter") => "content_filter",
        _ => "stop",
    }
}

#[derive(Debug, Default)]
pub struct Step {
    pub events: Vec<Value>,
    pub send_done_marker: bool,
}

impl Step {
    fn none() -> Self {
        Self { events: Vec::new(), send_done_marker: false }
    }
}

/// 纯状态机：将 Ashna 的 Vercel AI SDK v5 UI-message SSE `data:` 负载翻译为 OpenAI Chat SSE JSON 帧。
/// 终止纪律：finish / [DONE] 只产出一次终止帧与一次 [DONE]；error 或截断 EOF 只返回 Err，绝不伪造 stop 或补 [DONE]。
pub struct Translator {
    id: String,
    model: String,
    created: i64,
    started: bool,
    finished: bool,
    closed: bool,
    text_bytes: usize,
}

impl Translator {
    pub fn new(id: String, model: String, created: i64) -> Self {
        Self { id, model, created, started: false, finished: false, closed: false, text_bytes: 0 }
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    fn chunk(&self, delta: Value, finish_reason: Value) -> Value {
        json!({
            "id": self.id.as_str(),
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model.as_str(),
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish_reason }]
        })
    }

    fn close_with(&mut self, reason: &str) -> Step {
        if self.closed {
            return Step::none();
        }
        self.closed = true;
        self.finished = true;
        let mut events = Vec::with_capacity(2);
        if !self.started {
            self.started = true;
            events.push(self.chunk(json!({ "role": "assistant" }), Value::Null));
        }
        events.push(self.chunk(json!({}), json!(reason)));
        Step { events, send_done_marker: true }
    }

    pub fn consume_data(&mut self, payload: &str) -> Result<Step> {
        if self.closed {
            return Ok(Step::none());
        }
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Ok(Step::none());
        }
        if trimmed == "[DONE]" {
            return Ok(self.close_with("stop"));
        }
        let event: Value = match serde_json::from_str::<Value>(trimmed) {
            Ok(value) if value.is_object() => value,
            _ => return Ok(Step::none()),
        };
        match event["type"].as_str() {
            Some("text-delta") => {
                let delta = event["delta"].as_str().unwrap_or("");
                if delta.is_empty() {
                    return Ok(Step::none());
                }
                self.text_bytes = self.text_bytes.saturating_add(delta.len());
                if self.text_bytes > MAX_STREAM_TEXT_BYTES {
                    return Err(Error::http(502, "Ashna 回复文本超过 8 MiB 流式上限").with_code("ashna_stream_too_large"));
                }
                let mut out = Vec::with_capacity(2);
                if !self.started {
                    self.started = true;
                    out.push(self.chunk(json!({ "role": "assistant" }), Value::Null));
                }
                out.push(self.chunk(json!({ "content": delta }), Value::Null));
                Ok(Step { events: out, send_done_marker: false })
            }
            Some("finish") => {
                let reason = finish_reason_of(event["finishReason"].as_str());
                Ok(self.close_with(reason))
            }
            Some("error") => {
                let raw_text = event["errorText"].as_str()
                    .or_else(|| event["error"].as_str())
                    .unwrap_or("Ashna 上游流式处理出错");
                let clean = util::redact(raw_text, &[], 300);
                Err(Error::http(502, format!("Ashna 流内错误：{clean}")).with_code("ashna_stream_error"))
            }
            // start / start-step / text-start / text-end / finish-step / data-* / tool-* / source-url 等一律忽略。
            _ => Ok(Step::none()),
        }
    }

    /// 上游 EOF 收尾：只有已经见过 finish 或 [DONE] 才算正常结束，否则按截断错误处理。
    pub fn finish_eof(&self) -> Result<Step> {
        if self.closed {
            return Ok(Step::none());
        }
        Err(Error::http(502, "Ashna 事件流在 finish 事件前中断（未收到完成信号，未伪装为正常 stop）")
            .with_code("ashna_stream_truncated"))
    }
}

fn emit_step(step: Step, head_sent: &mut bool) -> Result<()> {
    if step.events.is_empty() && !step.send_done_marker {
        return Ok(());
    }
    if !*head_sent {
        sdk::stream_head(200)?;
        *head_sent = true;
    }
    for event in &step.events {
        sdk::stream_event(event)?;
    }
    if step.send_done_marker {
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
    }
    Ok(())
}

/// 转发上游 SSE 到宿主标准 Chat SSE 通道；延迟到首个有效帧前才发 stream.head(200)。
/// 非流式客户端响应由宿主聚合器统一聚合。
pub fn forward(response: http::Response, model: &str, session: &Session) -> Result<()> {
    let mut response = response;
    let completion_id = format!("chatcmpl-{}", util::new_object_id()?);
    let created = (util::now_ms()? / 1000).max(0);
    let mut translator = Translator::new(completion_id, model.to_string(), created);
    let mut decoder = sdk::sse::SseDecoder::default();
    let mut head_sent = false;

    let result: Result<()> = (|| {
        let mut last_check = util::now_ms()?;
        'read: while let Some(bytes) = response.read().map_err(|e| errors::network_error(&e, "Ashna 对话流读取"))? {
            if bytes.is_empty() {
                continue;
            }
            let payloads = decoder.push(&bytes).map_err(|e| {
                Error::http(502, format!("Ashna 上游 SSE 帧解析失败：{}", e.message)).with_code("ashna_sse_decode")
            })?;
            for payload in payloads {
                let now = util::now_ms()?;
                if now.saturating_sub(last_check) >= 2_000 {
                    session.check()?;
                    last_check = now;
                }
                let step = translator.consume_data(&payload)?;
                let closed = translator.closed();
                emit_step(step, &mut head_sent)?;
                if closed {
                    break 'read;
                }
            }
        }

        if !translator.closed() {
            // 冲刷末尾未以空行结尾的残留 SSE 帧。
            let tail = decoder.push(b"\n\n").map_err(|e| {
                Error::http(502, format!("Ashna 上游 SSE 尾帧解析失败：{}", e.message)).with_code("ashna_sse_decode")
            })?;
            for payload in tail {
                let step = translator.consume_data(&payload)?;
                let closed = translator.closed();
                emit_step(step, &mut head_sent)?;
                if closed {
                    break;
                }
            }
        }

        if !translator.closed() {
            let step = translator.finish_eof()?;
            emit_step(step, &mut head_sent)?;
        }
        session.check()?;
        Ok(())
    })();

    if let Err(mut error) = result {
        error.message = session.redact(&error.message);
        if head_sent {
            // 流已开始：发送一次标准 error 帧并返回 Err，绝不发 stop 或 [DONE]。
            let _ = sdk::stream_event(&errors::stream_event(&error));
        }
        return Err(error);
    }
    Ok(())
}
