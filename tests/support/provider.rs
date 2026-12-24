//! A stand-in for Anthropic and OpenAI: answers every prompt with [`Provider::reply`] in the
//! format asked for, but only with a key or token that is valid right now, and accepts each
//! renewal token once, as the real services do.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::fake::Req;

pub const HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
];

pub fn rand_alnum(n: usize) -> String {
    let mut b = vec![0u8; n];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut b).unwrap();
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    b.into_iter()
        .map(|x| A[x as usize % A.len()] as char)
        .collect()
}

pub fn b64url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// An OpenAI-style token. `iat` lies in the past, or a forced renewal would count as too soon.
pub fn jwt(lasts_s: i64, tag: &str) -> String {
    let now = now_s() as i64;
    let claims = json!({"iat": now - 3600, "exp": now + lasts_s, "tag": tag,
        "email": "t@example.com",
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-1", "chatgpt_plan_type": "pro",
            "chatgpt_user_id": "user-1"},
        "https://api.openai.com/profile": {"email": "t@example.com"}});
    format!(
        "{}.{}.{}",
        b64url(br#"{"alg":"RS256","typ":"JWT"}"#),
        b64url(claims.to_string().as_bytes()),
        rand_alnum(86)
    )
}

/// A ChatGPT login; `at` is where it renews.
#[derive(Clone)]
pub struct Account {
    pub who: &'static str,
    pub client: String,
    pub path: &'static str,
    pub access: String,
    pub refresh: String,
    pub id_token: String,
}

impl Account {
    pub fn new(who: &'static str, client: &str, path: &'static str) -> Account {
        let mut a = Account {
            who,
            client: client.into(),
            path,
            access: String::new(),
            refresh: String::new(),
            id_token: String::new(),
        };
        a.turn();
        a
    }

    fn turn(&mut self) {
        self.access = jwt(3600, self.who);
        self.id_token = jwt(3600, &format!("{}-id", self.who));
        self.refresh = format!("rt.{}", rand_alnum(60));
    }
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<String>,
    pub accounts: Vec<Account>,
    /// Every secret value handed out, for searching.
    pub ever: Vec<String>,
    pub renewed: u32,
    /// Requests that would have logged someone out or failed for them.
    pub wrong: Vec<String>,
    pub answered: Vec<String>,
    /// Model and body of each prompt.
    pub asked: Vec<(String, String)>,
}

pub struct Provider {
    pub reply: String,
    pub state: Mutex<State>,
}

impl Provider {
    pub fn new(keys: Vec<String>, accounts: Vec<Account>) -> Arc<Provider> {
        let mut ever = keys.clone();
        for a in &accounts {
            ever.extend([a.access.clone(), a.refresh.clone(), a.id_token.clone()]);
        }
        Arc::new(Provider {
            reply: format!("PONG{}", rand_alnum(8)),
            state: Mutex::new(State {
                keys,
                accounts,
                ever,
                ..Default::default()
            }),
        })
    }

    pub fn account(&self, who: &str) -> Account {
        let s = self.state.lock().unwrap();
        s.accounts.iter().find(|a| a.who == who).unwrap().clone()
    }

    /// The access token stops working before its time.
    pub fn end_access(&self, who: &str) {
        let mut s = self.state.lock().unwrap();
        s.accounts.iter_mut().find(|a| a.who == who).unwrap().access = "ended".into();
    }

    /// As if the access token had been handed out long ago: it is over, the login is not.
    pub fn age(&self, who: &str) -> Account {
        let mut s = self.state.lock().unwrap();
        let a = s.accounts.iter_mut().find(|a| a.who == who).unwrap();
        a.access = jwt(-60, who);
        let a = a.clone();
        s.ever.push(a.access.clone());
        a
    }

    pub fn wrong(&self) -> Vec<String> {
        self.state.lock().unwrap().wrong.clone()
    }

    pub fn answer(&self, req: &Req, w: &mut dyn Write) -> std::io::Result<()> {
        let path = req.path.split('?').next().unwrap();
        let body = String::from_utf8_lossy(&req.body).into_owned();
        if req.sni == "auth.openai.com" {
            return self.token(path, &body, w);
        }
        if req.header("upgrade").is_some() {
            return plain(w, 426, &json!({"error": "no web sockets here"}));
        }
        let bearer = req
            .header("authorization")
            .and_then(|a| a.strip_prefix("Bearer ").map(String::from));
        let given = req.header("x-api-key").or(bearer).unwrap_or_default();
        let who = {
            let s = self.state.lock().unwrap();
            let key = s.keys.contains(&given).then(|| "key".to_string());
            let good = |a: &&Account| a.access == given && !over(&a.access);
            let account = s.accounts.iter().find(good);
            key.or(account.map(|a| a.who.to_string()))
        };
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let asks = ["/messages", "/responses", "/chat/completions"]
            .iter()
            .find(|e| path.ends_with(**e));
        let Some(kind) = asks.filter(|_| req.method == "POST") else {
            if who.is_none() {
                return no_login(w);
            }
            return match path {
                "/backend-api/wham/accounts/check" => plain(
                    w,
                    200,
                    &json!({"accounts": [{"id": "acct-1", "plan_type": "pro",
                            "structure": "personal", "account_routing_override": "NO_CONSTRAINT",
                            "workspace_backend_origin": "https://chatgpt.com"}],
                        "account_ordering": ["acct-1"], "default_account_id": "acct-1"}),
                ),
                p if p.ends_with("/models") => {
                    plain(w, 200, &json!({"object": "list", "data": [], "models": []}))
                }
                p if p.ends_with("/count_tokens") => plain(w, 200, &json!({"input_tokens": 5})),
                _ => plain(w, 404, &json!({"error": {"message": "not here"}})),
            };
        };
        let Some(who) = who else {
            let mut s = self.state.lock().unwrap();
            s.wrong.push(format!("{}{path}: not logged in", req.sni));
            drop(s);
            return no_login(w);
        };
        let agent = req.header("user-agent").unwrap_or_default();
        self.state
            .lock()
            .unwrap()
            .answered
            .push(format!("{who} {}{path} {agent}", req.sni));
        let model = v["model"].as_str().unwrap_or("m").to_string();
        let body = v.to_string();
        self.state.lock().unwrap().asked.push((model.clone(), body));
        // Codex compresses its requests to ChatGPT, and always streams.
        let stream = v["stream"].as_bool().unwrap_or(v.is_null());
        match *kind {
            "/messages" => self.anthropic(&model, stream, w),
            "/responses" => self.responses(&model, stream, w),
            _ => self.completions(&model, stream, w),
        }
    }

    fn token(&self, path: &str, body: &str, w: &mut dyn Write) -> std::io::Result<()> {
        let mut s = self.state.lock().unwrap();
        let field = |k: &str| -> String {
            if let Ok(v) = serde_json::from_str::<Value>(body) {
                return v[k].as_str().unwrap_or("").into();
            }
            body.split('&')
                .find_map(|p| p.strip_prefix(&format!("{k}=")))
                .unwrap_or("")
                .into()
        };
        if path.ends_with("/revoke") {
            s.wrong.push(format!("logged out by {path}"));
            return plain(w, 200, &json!({}));
        }
        let (refresh, client) = (field("refresh_token"), field("client_id"));
        let form = !body.starts_with('{');
        let sharing = path == "/api/accounts/oauth/token";
        let i = s
            .accounts
            .iter()
            .position(|a| a.refresh == refresh && a.client == client && a.path == path);
        let Some(i) = i.filter(|_| form == sharing) else {
            s.wrong
                .push(format!("{path}: used or unknown renewal token"));
            return plain(w, 400, &json!({"error": "invalid_grant"}));
        };
        s.accounts[i].turn();
        s.renewed += 1;
        let a = s.accounts[i].clone();
        s.ever
            .extend([a.access.clone(), a.refresh.clone(), a.id_token.clone()]);
        drop(s);
        plain(
            w,
            200,
            &json!({"access_token": a.access, "refresh_token": a.refresh, "id_token": a.id_token,
                "token_type": "Bearer", "expires_in": 3600,
                "scope": "openid profile email offline_access chatgpt.tokens.use.direct"}),
        )
    }

    fn anthropic(&self, model: &str, stream: bool, w: &mut dyn Write) -> std::io::Result<()> {
        let usage = json!({"input_tokens": 5, "output_tokens": 5});
        let msg = |content: Value, stop: Value| {
            json!({"id": "msg_1", "type": "message", "role": "assistant",
                "model": model, "content": content, "stop_reason": stop, "stop_sequence": null,
                "usage": usage})
        };
        if !stream {
            let text = json!([{"type": "text", "text": self.reply}]);
            return plain(w, 200, &msg(text, "end_turn".into()));
        }
        events(
            w,
            &[
                json!({"type": "message_start", "message": msg(json!([]), Value::Null)}),
                json!({"type": "content_block_start", "index": 0,
                    "content_block": {"type": "text", "text": ""}}),
                json!({"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta", "text": self.reply}}),
                json!({"type": "content_block_stop", "index": 0}),
                json!({"type": "message_delta", "usage": {"output_tokens": 5},
                    "delta": {"stop_reason": "end_turn", "stop_sequence": null}}),
                json!({"type": "message_stop"}),
            ],
        )
    }

    fn responses(&self, model: &str, stream: bool, w: &mut dyn Write) -> std::io::Result<()> {
        let part = json!({"type": "output_text", "text": self.reply, "annotations": []});
        let item = json!({"id": "msg_1", "type": "message", "role": "assistant",
            "status": "completed", "content": [part]});
        let response = |status: &str, output: Value| {
            json!({"id": "resp_1", "object": "response", "created_at": now_s(),
                "status": status, "model": model, "output": output, "error": null,
                "incomplete_details": null, "parallel_tool_calls": true, "tools": [],
                "usage": {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0}}})
        };
        let done = response("completed", json!([item]));
        if !stream {
            return plain(w, 200, &done);
        }
        let mut list = vec![
            json!({"type": "response.created", "response": response("in_progress", json!([]))}),
            json!({"type": "response.output_item.added", "output_index": 0,
                "item": {"id": "msg_1", "type": "message", "role": "assistant",
                    "status": "in_progress", "content": []}}),
            json!({"type": "response.content_part.added", "item_id": "msg_1", "output_index": 0,
                "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}}),
            json!({"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0,
                "content_index": 0, "delta": self.reply}),
            json!({"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0,
                "content_index": 0, "text": self.reply}),
            json!({"type": "response.content_part.done", "item_id": "msg_1", "output_index": 0,
                "content_index": 0, "part": part}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
            json!({"type": "response.completed", "response": done}),
        ];
        for (i, e) in list.iter_mut().enumerate() {
            e["sequence_number"] = i.into();
        }
        events(w, &list)
    }

    pub fn completions(&self, model: &str, stream: bool, w: &mut dyn Write) -> std::io::Result<()> {
        let usage = json!({"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10});
        if !stream {
            return plain(
                w,
                200,
                &json!({"id": "c1", "object": "chat.completion", "created": now_s(), "model": model,
                    "choices": [{"index": 0, "finish_reason": "stop",
                        "message": {"role": "assistant", "content": self.reply}}], "usage": usage}),
            );
        }
        let chunk = |delta: Value, end: Value, usage: Value| {
            json!({"id": "c1", "object": "chat.completion.chunk",
                "created": now_s(), "model": model, "usage": usage,
                "choices": [{"index": 0, "delta": delta, "finish_reason": end}]})
        };
        let all = [
            chunk(
                json!({"role": "assistant", "content": self.reply}),
                Value::Null,
                Value::Null,
            ),
            chunk(json!({}), "stop".into(), usage),
        ];
        let mut text: String = all.iter().map(|c| format!("data: {c}\n\n")).collect();
        text.push_str("data: [DONE]\n\n");
        head(w, 200, "text/event-stream", text.len())?;
        w.write_all(text.as_bytes())
    }
}

fn no_login(w: &mut dyn Write) -> std::io::Result<()> {
    let e = json!({"type": "authentication_error", "code": "token_expired",
        "message": "invalid credentials"});
    plain(w, 401, &json!({"error": e}))
}

fn over(token: &str) -> bool {
    let claims = token.split('.').nth(1).unwrap_or("");
    let at = claims_exp(claims).unwrap_or(0);
    at <= now_s()
}

fn claims_exp(b64: &str) -> Option<u64> {
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = vec![];
    for c in b64.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    serde_json::from_slice::<Value>(&out).ok()?["exp"].as_u64()
}

fn head(w: &mut dyn Write, status: u16, kind: &str, len: usize) -> std::io::Result<()> {
    write!(
        w,
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {len}\r\n\r\n"
    )
}

fn plain(w: &mut dyn Write, status: u16, v: &Value) -> std::io::Result<()> {
    let b = v.to_string();
    head(w, status, "application/json", b.len())?;
    w.write_all(b.as_bytes())
}

fn events(w: &mut dyn Write, list: &[Value]) -> std::io::Result<()> {
    let text: String = list
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
        .collect();
    head(w, 200, "text/event-stream", text.len())?;
    w.write_all(text.as_bytes())
}
