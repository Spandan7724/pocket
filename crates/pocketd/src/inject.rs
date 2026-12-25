//! Per-pocket interception hooks: credential injection (placeholders → real values, only for
//! a secret's bound hosts), host-side ChatGPT token refresh (Q3, D21) and, later, push
//! guardrails. The guest never sees a real value unless the user opted in to copying it.

use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use pocket_net::mitm::{Action, Answer, AnswerFut, HookFut, LocalResponse, MitmHooks, ReqHead};
use pocket_net::policy::normalize_host;
use pocket_proto::rpc::{ErrorCode, SecretInfo};
use serde::{Deserialize, Serialize};

use crate::daemon::{Daemon, R, err, random_bytes};
use crate::logins::{self, Failed, Given, Logins, Secret};

/// Codex's OAuth client id and token endpoint (codex-rs `login/src/auth/manager.rs`).
pub const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_TOKEN_HOST: &str = "auth.openai.com";
pub const CODEX_TOKEN_PATH: &str = "/oauth/token";
/// A forced renewal (the token is still good, but the VM's program wants another one) goes to
/// the provider at most this often.
const FORCED_EVERY: Duration = Duration::from_secs(5 * 60);
/// Refresh the real access token on the host when it expires within this window.
const REFRESH_WINDOW_S: u64 = 15 * 60;

/// What a pocket remembers about each injected secret (pocket meta; no real values).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InjectedSecret {
    pub name: String,
    pub placeholder: String,
    #[serde(default)]
    pub copy_in: bool,
    /// ChatGPT logins: placeholder access and id tokens currently held by the guest.
    #[serde(default)]
    pub access_placeholder: Option<String>,
    #[serde(default)]
    pub id_placeholder: Option<String>,
}

/// A Codex `auth.json` from a ChatGPT login.
#[derive(Debug, Clone)]
pub struct ChatGpt {
    pub raw: serde_json::Value,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub account_id: Option<String>,
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// RFC 3339 UTC timestamp (Codex's `last_refresh`).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let t = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        (t / 60) % 60,
        t % 60
    )
}

pub fn jwt_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?).ok()
}

pub fn jwt_exp(token: &str) -> Option<u64> {
    jwt_claims(token)?.get("exp")?.as_u64()
}

/// Same header and claims (clients read expiry and account from them), random signature:
/// it identifies the real token to the proxy and is worthless anywhere else.
pub fn placeholder_jwt(real: &str) -> String {
    let mut parts = real.splitn(3, '.');
    let (h, p) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let sig_len = parts.next().map(str::len).unwrap_or(43).max(43);
    let sig: String = URL_SAFE_NO_PAD
        .encode(random_bytes(sig_len))
        .chars()
        .take(sig_len)
        .collect();
    format!("{h}.{p}.{sig}")
}

impl ChatGpt {
    pub fn parse(json: &str) -> R<ChatGpt> {
        let bad = |why: &str| {
            err(
                ErrorCode::BadRequest,
                format!("not a Codex ChatGPT login: {why}"),
            )
            .hint("run `codex login` on the host first, then `pocket login openai --from-codex`")
        };
        let raw: serde_json::Value = serde_json::from_str(json).map_err(|_| bad("invalid JSON"))?;
        let t = raw.get("tokens").ok_or_else(|| bad("no tokens"))?;
        let s = |k: &str| {
            t.get(k)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty() && !v.contains(char::is_whitespace))
                .map(String::from)
                .ok_or_else(|| bad(&format!("no {k}")))
        };
        Ok(ChatGpt {
            id_token: s("id_token")?,
            access_token: s("access_token")?,
            refresh_token: s("refresh_token")?,
            account_id: t
                .get("account_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            raw,
        })
    }

    pub fn to_json(&self) -> String {
        let mut raw = self.raw.clone();
        raw["tokens"]["id_token"] = self.id_token.clone().into();
        raw["tokens"]["access_token"] = self.access_token.clone().into();
        raw["tokens"]["refresh_token"] = self.refresh_token.clone().into();
        raw["last_refresh"] = rfc3339(now_s()).into();
        serde_json::to_string_pretty(&raw).unwrap()
    }

    /// The guest's `auth.json`: placeholders for every token, the real account id.
    pub fn guest_auth_json(&self, s: &InjectedSecret) -> String {
        serde_json::to_string_pretty(&serde_json::json!({
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": s.id_placeholder,
                "access_token": s.access_placeholder,
                "refresh_token": s.placeholder,
                "account_id": self.account_id,
            },
            "last_refresh": rfc3339(now_s()),
        }))
        .unwrap()
    }
}

/// Upstream access for host-side requests (same resolver/connector as the pocket proxy).
pub struct Net {
    pub resolver: Arc<dyn pocket_net::proxy::Resolver>,
    pub connector: Arc<dyn pocket_net::proxy::Connector>,
    pub tls: Arc<rustls::ClientConfig>,
}

pub struct Item {
    pub info: SecretInfo,
    pub real: String,
    pub meta: InjectedSecret,
    pub chat: Option<ChatGpt>,
    /// Access-token placeholders the guest may still hold from before a refresh.
    pub old_access: Vec<String>,
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(d) => {
            host.len() > d.len() + 1
                && host.ends_with(d)
                && host.as_bytes()[host.len() - d.len() - 1] == b'.'
        }
        None => normalize_host(pattern) == host,
    }
}

pub struct PocketHooks {
    pub pocket_id: String,
    pub items: RwLock<Vec<Item>>,
    /// The agents' own logins, given to this VM as stand-ins.
    pub logins: RwLock<Vec<Given>>,
    pub source: Arc<Logins>,
    pub net: Arc<Net>,
    /// Renews the logins of the host.
    pub tokens: Arc<dyn logins::TokenService>,
    pub daemon: Weak<Daemon>,
    /// Push guardrails (M7) for these hosts.
    pub guard: RwLock<Option<crate::guard::PushGuard>>,
    refresh: tokio::sync::Mutex<()>,
}

impl PocketHooks {
    pub fn new(
        pocket_id: String,
        items: Vec<Item>,
        logins: Vec<Given>,
        source: Arc<Logins>,
        net: Net,
        daemon: Weak<Daemon>,
    ) -> PocketHooks {
        let net = Arc::new(net);
        PocketHooks {
            pocket_id,
            items: RwLock::new(items),
            logins: RwLock::new(logins),
            source,
            tokens: net.clone(),
            net,
            daemon,
            guard: RwLock::new(None),
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    fn bound(&self, host: &str) -> bool {
        self.items
            .read()
            .unwrap()
            .iter()
            .any(|i| !i.meta.copy_in && i.info.hosts.iter().any(|h| host_matches(h, host)))
            || self.logins.read().unwrap().iter().any(|g| {
                !g.copied
                    && (g.access.is_some() && host == CODEX_TOKEN_HOST
                        || self
                            .source
                            .login(g.agent, &g.id)
                            .is_some_and(|l| l.hosts.iter().any(|h| host_matches(h, host))))
            })
    }

    /// Renewals and logouts, at either of OpenAI's two token services.
    fn is_refresh(host: &str, req: &ReqHead) -> bool {
        host == CODEX_TOKEN_HOST
            && req.method == "POST"
            && [
                CODEX_TOKEN_PATH,
                "/oauth/revoke",
                "/api/accounts/oauth/token",
                "/api/accounts/oauth/revoke",
            ]
            .contains(&req.path.split('?').next().unwrap_or(""))
    }

    /// Answers a request to the token service that is about a login of the host.
    async fn token_service(&self, req: &ReqHead, body: &[u8]) -> Option<LocalResponse> {
        let text = form_decoded(&String::from_utf8_lossy(body));
        let path = req.path.split('?').next().unwrap_or("");
        let given = self.logins.read().unwrap().clone();
        let given = given.into_iter().find(|g| !g.copied && g.is_in(&text));
        let item = self.items.read().unwrap().iter().position(|i| {
            let m = &i.meta;
            let tokens = m.access_placeholder.iter().chain(&i.old_access);
            i.chat.is_some()
                && !m.copy_in
                && tokens
                    .chain([&m.placeholder])
                    .any(|t| text.contains(t.as_str()))
        });
        if given.is_none() && item.is_none() {
            return None;
        }
        if path.ends_with("/revoke") {
            return Some(answer(
                200,
                &serde_json::json!({}),
                "logout inside the VM; the host stays logged in",
            ));
        }
        Some(match (given, item) {
            (Some(g), _) => self.renew_given(g).await,
            (None, Some(i)) => self.chatgpt_refresh(i).await,
            (None, None) => return None,
        })
    }

    /// Fresh stand-ins for a login of the host, renewed there first when that is needed.
    async fn renew_given(&self, g: Given) -> LocalResponse {
        let _g = self.refresh.lock().await;
        let lost = |why: &str| {
            answer(
                401,
                &serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": format!(
                        "pocket: {why}; log in to {} on the host again", g.agent.label()),
                }),
                &format!("{}: {why}", g.agent.label()),
            )
        };
        let account = self.source.login(g.agent, &g.id).map(|l| l.secret);
        let Some(Secret::Account(mut a)) = account else {
            return lost("the login is gone from the host, or switched off in `pocket config`");
        };
        // Another request may have renewed it while this one waited.
        let g = self.given(&g).unwrap_or(g.clone());
        let same = g
            .access
            .as_ref()
            .is_some_and(|x| x.of == logins::hash(&a.access));
        let forced = same
            && !self
                .source
                .renewed_within(g.agent, &g.id, &a.access, FORCED_EVERY);
        if forced || !a.valid_for(REFRESH_WINDOW_S * 1000) {
            let r = logins::renew(
                self.source.clone(),
                self.tokens.clone(),
                g.agent,
                g.id.clone(),
                a.access.clone(),
            );
            match r.await {
                Ok(n) => *a = n,
                // The provider still takes it, whatever becomes of the login later.
                Err(why) if a.valid_for(60_000) && !(forced && matches!(why, Failed::Over(_))) => {
                    tracing::warn!("{}: renewal on the host: {why}", g.agent.label());
                }
                Err(Failed::Over(why)) => {
                    tracing::warn!("{}: renewal on the host: {why}", g.agent.label());
                    return lost(&why);
                }
                Err(Failed::Now(why)) => {
                    tracing::warn!("{}: renewal on the host: {why}", g.agent.label());
                    return answer(
                        503,
                        &serde_json::json!({
                            "error": "temporarily_unavailable",
                            "error_description": format!("pocket: {why}"),
                        }),
                        &why,
                    );
                }
            }
        }
        let mut n = g.clone();
        n.access = g.access.as_ref().map(|x| x.renewed(&a));
        let body = n.renewal(&a);
        self.keep_given(n);
        answer(200, &body, "token refresh answered by pocket (host-side)")
    }

    fn given(&self, like: &Given) -> Option<Given> {
        let all = self.logins.read().unwrap();
        all.iter()
            .find(|x| x.agent == like.agent && x.id == like.id)
            .cloned()
    }

    fn keep_given(&self, n: Given) {
        let all = {
            let mut all = self.logins.write().unwrap();
            match all.iter_mut().find(|x| x.agent == n.agent && x.id == n.id) {
                Some(x) => *x = n,
                None => all.push(n),
            }
            all.clone()
        };
        if let Some(d) = self.daemon.upgrade() {
            d.update_logins(&self.pocket_id, all);
        }
    }

    /// Puts the real values in place of the stand-ins of the agents' logins, only for the
    /// hosts each belongs to.
    async fn inject_logins(&self, host: &str, req: &mut ReqHead, hide: &mut Hide) -> bool {
        let given = self.logins.read().unwrap().clone();
        let mut injected = false;
        for g in given.iter().filter(|g| !g.copied) {
            let mut logins = req.headers.iter().filter(|(k, _)| carries_login(k));
            if !logins.any(|(_, v)| in_header(v, g)) {
                continue;
            }
            let Some(l) = self.source.login(g.agent, &g.id) else {
                continue;
            };
            if !l.hosts.iter().any(|h| host_matches(h, host)) {
                continue;
            }
            let (pairs, account): (Vec<(&String, String)>, _) = match (l.secret, &g.access) {
                (Secret::Key(k), None) => (vec![(&g.stand_in, k)], None),
                (Secret::Account(mut a), Some(x)) => {
                    // A VM that slept, or a program with its own idea of the time.
                    if !a.valid_for(5_000) {
                        let r = logins::renew(
                            self.source.clone(),
                            self.tokens.clone(),
                            g.agent,
                            g.id.clone(),
                            a.access.clone(),
                        );
                        match r.await {
                            Ok(n) => *a = n,
                            Err(e) => {
                                tracing::warn!("{}: renewal on the host: {e}", g.agent.label())
                            }
                        }
                    }
                    let real = &a.access;
                    (
                        x.tokens().map(|t| (t, real.clone())).collect(),
                        a.account_id,
                    )
                }
                // A key on the host now and an account in the VM, or the other way round.
                _ => continue,
            };
            let mut hit = false;
            for (ph, real) in &pairs {
                hit |= swap(req, None, ph, real, hide);
            }
            // The host may be logged in to another account since the VM got its stand-ins.
            const ACCOUNT: &str = "chatgpt-account-id";
            if let (true, Some(id), true) = (hit, account, req.header(ACCOUNT).is_some()) {
                req.set_header(ACCOUNT, id);
            }
            injected |= hit;
        }
        injected
    }

    /// Answers the guest's refresh request with fresh placeholders, refreshing the real
    /// tokens on the host first when they are close to expiry.
    async fn chatgpt_refresh(&self, idx: usize) -> LocalResponse {
        let _g = self.refresh.lock().await;
        let (chat, name) = {
            let items = self.items.read().unwrap();
            (
                items[idx].chat.clone().unwrap(),
                items[idx].info.name.clone(),
            )
        };
        let mut chat = chat;
        let fresh = jwt_exp(&chat.access_token).is_some_and(|e| e > now_s() + REFRESH_WINDOW_S);
        if !fresh {
            match self.refresh_upstream(&chat).await {
                Ok(new) => {
                    if let Some(d) = self.daemon.upgrade() {
                        d.chatgpt_refreshed(&name, &chat, &new);
                    }
                    chat = new;
                }
                Err(e) => {
                    tracing::warn!("{name}: host-side token refresh failed: {e}");
                    return LocalResponse {
                        status: 401,
                        content_type: "application/json".into(),
                        extra_headers: vec![],
                        body: serde_json::to_vec(&serde_json::json!({
                            "error": "refresh_failed",
                            "error_description": "pocket could not refresh the ChatGPT login on the host; run `codex login` on the host and `pocket login openai --from-codex`",
                        }))
                        .unwrap(),
                        reason: format!("host-side refresh failed: {e}"),
                        denied: true,
                    };
                }
            }
        }
        let (body, meta) = {
            let mut items = self.items.write().unwrap();
            let it = &mut items[idx];
            if let Some(old) = it.meta.access_placeholder.take() {
                it.old_access.push(old);
                if it.old_access.len() > 4 {
                    it.old_access.remove(0);
                }
            }
            it.meta.access_placeholder = Some(placeholder_jwt(&chat.access_token));
            it.meta.id_placeholder = Some(placeholder_jwt(&chat.id_token));
            it.chat = Some(chat);
            (
                serde_json::json!({
                    "id_token": it.meta.id_placeholder,
                    "access_token": it.meta.access_placeholder,
                    "refresh_token": it.meta.placeholder,
                    "token_type": "Bearer",
                }),
                it.meta.clone(),
            )
        };
        if let Some(d) = self.daemon.upgrade() {
            d.update_injected(&self.pocket_id, &meta);
        }
        LocalResponse {
            status: 200,
            content_type: "application/json".into(),
            extra_headers: vec![("Cache-Control".into(), "no-store".into())],
            body: serde_json::to_vec(&body).unwrap(),
            reason: "token refresh answered by pocket (host-side)".into(),
            denied: false,
        }
    }

    async fn refresh_upstream(&self, chat: &ChatGpt) -> std::io::Result<ChatGpt> {
        let body = serde_json::to_vec(&serde_json::json!({
            "client_id": CODEX_CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": chat.refresh_token,
            "scope": "openid profile email",
        }))
        .unwrap();
        let r = pocket_net::client::request(
            &*self.net.resolver,
            &*self.net.connector,
            self.net.tls.clone(),
            CODEX_TOKEN_HOST,
            "POST",
            CODEX_TOKEN_PATH,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            &body,
        )
        .await?;
        if r.status != 200 {
            return Err(std::io::Error::other(format!(
                "token endpoint answered {}",
                r.status
            )));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&r.body).map_err(std::io::Error::other)?;
        let mut new = chat.clone();
        let take = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        new.access_token = take("access_token")
            .ok_or_else(|| std::io::Error::other("no access_token in reply"))?;
        if let Some(t) = take("id_token") {
            new.id_token = t;
        }
        if let Some(t) = take("refresh_token") {
            new.refresh_token = t;
        }
        Ok(new)
    }
}

fn answer(status: u16, body: &serde_json::Value, reason: &str) -> LocalResponse {
    LocalResponse {
        status,
        content_type: "application/json".into(),
        extra_headers: vec![("Cache-Control".into(), "no-store".into())],
        body: serde_json::to_vec(body).unwrap(),
        reason: reason.into(),
        denied: status >= 400,
    }
}

/// `%XX` decoded, for bodies sent as a form; JSON has none in tokens.
pub(crate) fn form_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn in_header(v: &str, g: &Given) -> bool {
    g.is_in(v)
        || v.split_once(' ')
            .filter(|(s, _)| s.eq_ignore_ascii_case("basic"))
            .and_then(|(_, c)| STANDARD.decode(c.trim()).ok())
            .is_some_and(|c| g.is_in(&String::from_utf8_lossy(&c)))
}

/// Whether a header of this name is meant for a login. Servers repeat others in their answers
/// (`Origin`, `X-Request-Id`, `Idempotency-Key`), and that would hand the login to the VM.
fn carries_login(name: &str) -> bool {
    const FOR_LOGINS: &[&str] = &[
        "auth",
        "token",
        "key",
        "secret",
        "passw",
        "credential",
        "bearer",
        "jwt",
    ];
    const NOT: &[&str] = &["idempot", "csrf", "xsrf"];
    let n = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| n.contains(w));
    has(FOR_LOGINS)
        && !has(NOT)
        && !["sec-", "x-forwarded-", "access-control-"]
            .iter()
            .any(|p| n.starts_with(p))
}

/// Puts `real` in place of `ph` in the headers for logins, and in `own`, the one the user named
/// for this secret, wherever it stands there.
fn swap(req: &mut ReqHead, own: Option<&str>, ph: &str, real: &str, hide: &mut Hide) -> bool {
    let mut hit = false;
    for (k, v) in req.headers.iter_mut() {
        let mine = own.is_some_and(|o| k.eq_ignore_ascii_case(o));
        let new = match substitute(v, ph, real) {
            Some(n) if mine || carries_login(k) => n,
            None if mine && v.contains(ph) => v.replace(ph, real),
            _ => continue,
        };
        hide.add(real, ph);
        if let (Some(new), Some(old)) = (basic(&new), basic(v)) {
            hide.pair(new.trim_end_matches('='), old);
        }
        *v = new;
        hit = true;
    }
    hit
}

fn basic(value: &str) -> Option<&str> {
    let (scheme, cred) = value.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("basic").then_some(cred.trim())
}

/// Replaces `ph` with `real` where a login stands in a header: as the whole value, after the name
/// of a scheme, as a parameter there, or as user or password in `Basic` credentials.
fn substitute(value: &str, ph: &str, real: &str) -> Option<String> {
    let value = value.trim();
    if ph.is_empty() || value == ph {
        return (value == ph && !ph.is_empty()).then(|| real.to_string());
    }
    if let Some(cred) = basic(value) {
        let plain = String::from_utf8(STANDARD.decode(cred).ok()?).ok()?;
        let (user, pass) = match plain.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (plain.as_str(), None),
        };
        if user != ph && pass != Some(ph) {
            return None;
        }
        let new = |s: &str| if s == ph { real } else { s }.to_string();
        let plain = match pass {
            Some(p) => format!("{}:{}", new(user), new(p)),
            None => new(user),
        };
        return Some(format!("{} {}", &value[..5], STANDARD.encode(plain)));
    }
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return None;
    }
    if rest.trim() == ph {
        return Some(format!("{scheme} {}", rest.replace(ph, real)));
    }
    let mut hit = false;
    let params: Vec<String> = rest
        .split(',')
        .map(|p| match p.split_once('=') {
            Some((k, v)) if v.trim().trim_matches('"') == ph => {
                hit = true;
                format!("{k}={}", v.replace(ph, real))
            }
            _ => p.to_string(),
        })
        .collect();
    hit.then(|| format!("{scheme} {}", params.join(",")))
}

/// The real values put into a request, to be taken out of its answer: a server may quote what it
/// was sent.
#[derive(Default)]
struct Hide(Vec<(Vec<u8>, Vec<u8>)>);

/// A shorter value would turn up by chance in ordinary answers.
const MIN_HIDDEN: usize = 8;

impl Hide {
    /// `real` and the ways servers write a quoted value.
    fn add(&mut self, real: &str, ph: &str) {
        if real.len() < MIN_HIDDEN {
            return;
        }
        let json = |s: &str| {
            serde_json::to_string(s)
                .unwrap()
                .trim_matches('"')
                .to_string()
        };
        let percent = |s: &str| -> String {
            s.bytes()
                .map(|b| match b {
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        char::from(b).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect()
        };
        self.pair(real, ph);
        self.pair(&json(real), &json(ph));
        self.pair(&json(real).replace('/', "\\/"), &json(ph));
        self.pair(&percent(real), &percent(ph));
        let encoded = STANDARD.encode(real);
        // The last letter depends on what follows.
        let whole = real.len() / 3 * 4;
        self.pair(&encoded[..whole], &STANDARD.encode(ph));
    }

    /// Both of one length, so that the answer keeps its own.
    fn pair(&mut self, real: &str, ph: &str) {
        if ph.is_empty() || self.0.iter().any(|(r, _)| r == real.as_bytes()) {
            return;
        }
        let shown = ph.bytes().cycle().take(real.len()).collect();
        self.0.push((real.into(), shown));
    }
}

impl MitmHooks for PocketHooks {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        port == 443
            && (self.bound(host)
                || crate::net::opened_for_tests(host)
                || self
                    .guard
                    .read()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|g| g.covers(host)))
    }

    /// Only where the guard of protected branches is all that holds back a real login: one that
    /// was copied into the VM. Without that, whoever says to be a container just gets no login.
    fn intercepts_container(&self, host: &str, port: u16) -> bool {
        let guarded = |g: &crate::guard::PushGuard| g.covers(host);
        let copied =
            |i: &Item| i.meta.copy_in && i.info.hosts.iter().any(|h| host_matches(h, host));
        port == 443
            && self.guard.read().unwrap().as_ref().is_some_and(guarded)
            && self.items.read().unwrap().iter().any(copied)
    }

    fn body_needed(&self, host: &str, req: &ReqHead) -> usize {
        if Self::is_refresh(host, req) && self.bound(host) {
            return 64 * 1024;
        }
        self.guard
            .read()
            .unwrap()
            .as_ref()
            .map_or(0, |g| g.body_needed(host, req))
    }

    fn request<'a>(
        &'a self,
        host: &'a str,
        req: &'a mut ReqHead,
        body: &'a [u8],
        complete: bool,
    ) -> HookFut<'a> {
        Box::pin(async move { self.exchange(host, req, body, complete).await.0 })
    }

    fn exchange<'a>(
        &'a self,
        host: &'a str,
        req: &'a mut ReqHead,
        body: &'a [u8],
        complete: bool,
    ) -> AnswerFut<'a> {
        Box::pin(async move {
            let respond = |r| (Action::Respond(r), Answer::default());
            let guard = self.guard.read().unwrap().clone();
            let mut push = crate::guard::Forward::default();
            if let Some(g) = guard {
                if let Some(resp) = g.check(host, req, body, complete) {
                    return respond(resp);
                }
                push = g.forward(host, req);
            }
            if Self::is_refresh(host, req)
                && let Some(r) = self.token_service(req, body).await
            {
                return respond(r);
            }
            if host == CODEX_TOKEN_HOST {
                // Real access tokens have no business at the login service.
                return (Action::Forward { injected: false }, Answer::default());
            }
            let mut hide = Hide::default();
            let mut injected = self.inject_logins(host, req, &mut hide).await;
            let items = self.items.read().unwrap();
            for it in items.iter() {
                if it.meta.copy_in || !it.info.hosts.iter().any(|h| host_matches(h, host)) {
                    continue;
                }
                let mut pairs: Vec<(&str, &str)> = vec![];
                match &it.chat {
                    Some(c) => {
                        for ph in it
                            .meta
                            .access_placeholder
                            .iter()
                            .chain(it.old_access.iter())
                        {
                            pairs.push((ph, &c.access_token));
                        }
                    }
                    None => pairs.push((&it.meta.placeholder, &it.real)),
                }
                let mut hit = false;
                let own = it.info.header.as_deref().and_then(|t| t.split_once(':'));
                for (ph, real) in &pairs {
                    hit |= swap(req, own.map(|(n, _)| n.trim()), ph, real, &mut hide);
                }
                if !hit
                    && let Some(tpl) = &it.info.header
                    && let Some((name, fmt)) = tpl.split_once(':')
                    && req.header(name.trim()).is_none()
                {
                    req.set_header(name.trim(), fmt.trim().replace("{}", &it.real));
                    hide.add(&it.real, &it.meta.placeholder);
                    hit = true;
                }
                injected |= hit;
            }
            if !hide.0.is_empty() {
                // What is compressed cannot be searched.
                req.set_header("Accept-Encoding", "identity".into());
            }
            let mut replace = hide.0;
            replace.extend(push.replace.map(|(a, b)| (a.to_vec(), b.to_vec())));
            (
                Action::Forward { injected },
                Answer {
                    replace,
                    reader: None,
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitution_and_matching() {
        assert_eq!(
            substitute("Bearer PH", "PH", "REAL").as_deref(),
            Some("Bearer REAL")
        );
        let basic = format!("Basic {}", STANDARD.encode("x-access-token:PH"));
        let out = substitute(&basic, "PH", "REAL").unwrap();
        assert_eq!(
            STANDARD
                .decode(out.strip_prefix("Basic ").unwrap())
                .unwrap(),
            b"x-access-token:REAL"
        );
        assert_eq!(substitute("Bearer other", "PH", "REAL"), None);
        assert!(host_matches("*.github.com", "api.github.com"));
        assert!(!host_matches("*.github.com", "github.com"));
        assert!(!host_matches("*.github.com", "evilgithub.com"));
        assert!(host_matches("api.anthropic.com", "api.anthropic.com"));
    }

    #[test]
    fn jwt_placeholders_keep_claims() {
        let claims = URL_SAFE_NO_PAD.encode(br#"{"exp":1900000000,"email":"a@b"}"#);
        let real = format!("eyJhbGciOiJSUzI1NiJ9.{claims}.realsignature0123456789");
        let ph = placeholder_jwt(&real);
        assert_ne!(ph, real);
        assert_eq!(jwt_exp(&ph), Some(1_900_000_000));
        assert!(!ph.ends_with("realsignature0123456789"));
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_760_000_000), "2025-10-09T08:53:20Z");
    }

    fn sent(name: &str, value: &str, own: Option<&str>) -> (String, Hide) {
        let mut r = ReqHead {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![(name.into(), value.into())],
        };
        let mut hide = Hide::default();
        let hit = swap(&mut r, own, "STAND-IN", "REAL/VALUE", &mut hide);
        let v = r.headers.remove(0).1;
        assert_eq!(hit, v != value, "{name}: {value}");
        assert_eq!(hit, !hide.0.is_empty());
        (v, hide)
    }

    #[test]
    fn a_login_goes_only_where_logins_go() {
        for (name, value) in [
            ("Authorization", "STAND-IN"),
            ("authorization", "Bearer STAND-IN"),
            ("Authorization", "token STAND-IN"),
            ("Authorization", "GenieKey  STAND-IN"),
            ("Authorization", "Token token=STAND-IN, email=\"a@b\""),
            (
                "Authorization",
                "MediaBrowser Client=\"x\", Token=\"STAND-IN\"",
            ),
            ("x-api-key", "STAND-IN"),
            ("api-key", "STAND-IN"),
            ("x-goog-api-key", "STAND-IN"),
            ("PRIVATE-TOKEN", "STAND-IN"),
            ("X-Token", "STAND-IN"),
            ("DD-APPLICATION-KEY", "STAND-IN"),
            ("X-Vault-Token", "STAND-IN"),
            ("X-Auth-Password", "STAND-IN"),
            ("CF-Access-Client-Secret", "STAND-IN"),
        ] {
            let (v, _) = sent(name, value, None);
            assert_eq!(v, value.replace("STAND-IN", "REAL/VALUE"), "{name}");
        }
        for (name, value) in [
            ("Origin", "https://STAND-IN"),
            ("Origin", "STAND-IN"),
            ("Referer", "STAND-IN"),
            ("Host", "STAND-IN"),
            ("User-Agent", "STAND-IN"),
            ("Accept", "STAND-IN"),
            ("Content-Type", "STAND-IN"),
            ("Cookie", "STAND-IN"),
            ("Range", "STAND-IN"),
            ("X-Request-Id", "STAND-IN"),
            ("Idempotency-Key", "STAND-IN"),
            ("X-CSRF-Token", "STAND-IN"),
            ("anthropic-beta", "STAND-IN"),
            ("anthropic-version", "STAND-IN"),
            ("Access-Control-Request-Headers", "STAND-IN"),
            ("Access-Control-Request-Method", "Bearer STAND-IN"),
            ("X-Forwarded-Access-Token", "STAND-IN"),
            ("Sec-WebSocket-Key", "STAND-IN"),
            ("Authorization", "STAND-IN x"),
            ("Authorization", "Bearer xSTAND-IN"),
            ("Authorization", "Bearer STAND-IN STAND-IN"),
            ("Authorization", "a: STAND-IN"),
            ("x-api-key", "x,STAND-IN"),
        ] {
            assert_eq!(sent(name, value, None).0, value, "{name}");
        }
        let basic = |s: &str| format!("Basic {}", STANDARD.encode(s));
        for c in [
            "x-access-token:STAND-IN",
            "STAND-IN:",
            "STAND-IN:x",
            "STAND-IN",
        ] {
            let real = basic(&c.replace("STAND-IN", "REAL/VALUE"));
            let (v, hide) = sent("Authorization", &basic(c), None);
            assert_eq!(v, real, "{c}");
            // Quoted by the server as it was sent.
            let quoted = real[6..].trim_end_matches('=').as_bytes();
            assert!(hide.0.iter().any(|(r, _)| r == quoted), "{c}");
        }
        let odd = basic("x:<STAND-IN>");
        assert_eq!(sent("Authorization", &odd, None).0, odd);
        // The user named the header for this secret.
        for (name, value) in [("X-Mine", "STAND-IN"), ("cookie", "a=b; sid=STAND-IN; c=d")] {
            let (v, _) = sent(
                name,
                value,
                Some(if name == "cookie" { "Cookie" } else { name }),
            );
            assert_eq!(v, value.replace("STAND-IN", "REAL/VALUE"));
        }
    }

    #[test]
    fn a_quoted_value_is_known_in_the_forms_servers_write() {
        let mut h = Hide::default();
        h.add("REAL/VALUE+\"1", "STAND-IN");
        for form in [
            "REAL/VALUE+\"1",
            r#"REAL/VALUE+\"1"#,
            r#"REAL\/VALUE+\"1"#,
            "REAL%2FVALUE%2B%221",
            &STANDARD.encode("REAL/VALUE+\"1")[..16],
        ] {
            let found = h.0.iter().find(|(r, _)| r == form.as_bytes());
            let (real, shown) = found.unwrap_or_else(|| panic!("{form}"));
            assert_eq!(real.len(), shown.len());
        }
        let mut h = Hide::default();
        h.add("on", "STAND-IN");
        assert!(h.0.is_empty(), "would change ordinary words");
    }
}
