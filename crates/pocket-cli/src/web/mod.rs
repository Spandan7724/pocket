//! An opt-in loopback dashboard. Browser requests never deserialize daemon RPC.
mod api;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::{CliError, Result};

struct Server {
    host: String,
    origin: String,
    key: String,
    demo: bool,
}

pub fn run(demo: bool, json: bool) -> Result<u8> {
    let err = |e| {
        CliError::io("start the local dashboard", e)
            .hint("check that IPv4 loopback is enabled and retry pocket web")
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(err)?;
    let host = listener.local_addr().map_err(err)?.to_string();
    let origin = format!("http://{host}");
    let mut bytes = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(err)?;
    let key = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let url = format!("{origin}/#{key}");
    if json {
        crate::json(&serde_json::json!({"url":url,"demo":demo}));
    } else {
        println!(
            "Open this private link in your browser\n\n  {url}\n\nKeep it private. Ctrl-C stops the dashboard."
        );
    }
    io::stdout().flush().map_err(err)?;
    let server = Arc::new(Server {
        host,
        origin,
        key,
        demo,
    });
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if Arc::strong_count(&server) > 16 {
            continue;
        }
        let shared = server.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = shared.handle(stream);
        });
    }
    Ok(0)
}

const POLICY: &str = "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nConnection: close\r\n";
fn reply(out: &mut TcpStream, status: &str, kind: &str, body: &str) -> io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {status}\r\n{POLICY}Content-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

enum Route {
    Asset(&'static str, &'static str),
    Api(usize),
}

impl Server {
    fn route(&self, r: &httparse::Request<'_, '_>) -> Option<Route> {
        let header = |name: &str| {
            let mut fields = r
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case(name));
            let first = fields.next()?;
            fields.next().is_none().then_some(first.value)
        };
        if r.version != Some(1)
            || header("host")? != self.host.as_bytes()
            || r.headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
        {
            return None;
        }
        match (r.method?, r.path?) {
            ("GET", "/") => Some(Route::Asset("text/html", include_str!("index.html"))),
            ("GET", "/style.css") => Some(Route::Asset("text/css", include_str!("style.css"))),
            ("GET", "/app.js") => Some(Route::Asset("text/javascript", include_str!("app.js"))),
            ("GET", "/demo.js") if self.demo => {
                Some(Route::Asset("text/javascript", include_str!("demo.js")))
            }
            ("POST", "/api")
                if header("origin")? == self.origin.as_bytes()
                    && header("x-pocket-key")? == self.key.as_bytes()
                    && header("content-type")? == b"application/json" =>
            {
                let len = std::str::from_utf8(header("content-length")?)
                    .ok()?
                    .parse()
                    .ok()?;
                (1..=4096).contains(&len).then_some(Route::Api(len))
            }
            _ => None,
        }
    }

    fn handle(&self, mut s: TcpStream) -> io::Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        let start = Instant::now();
        let mut buf = [0; 16384];
        let mut used = 0;
        let (offset, route) = loop {
            let n = s.read(&mut buf[used..])?;
            if n == 0 || start.elapsed() > Duration::from_secs(5) {
                return Ok(());
            }
            used += n;
            let mut headers = [httparse::EMPTY_HEADER; 48];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(&buf[..used]) {
                Ok(httparse::Status::Complete(len)) => break (len, self.route(&req)),
                Ok(httparse::Status::Partial) => continue,
                Err(_) => return reply(&mut s, "400 Bad Request", "text/plain", "Invalid request"),
            }
        };
        let len = match route {
            Some(Route::Asset(kind, body)) => return reply(&mut s, "200 OK", kind, body),
            None => {
                return reply(
                    &mut s,
                    "403 Forbidden",
                    "text/plain",
                    "Open the private link printed by pocket web.",
                );
            }
            Some(Route::Api(len)) => len,
        };
        let mut body = buf[offset..used].to_vec();
        if body.len() > len {
            return Ok(());
        }
        let have = body.len();
        body.resize(len, 0);
        let mut read = have;
        while read < len {
            let n = s.read(&mut body[read..])?;
            if n == 0 || start.elapsed() > Duration::from_secs(5) {
                return Ok(());
            }
            read += n;
        }
        let Ok(request) = serde_json::from_slice(&body) else {
            return reply(
                &mut s,
                "400 Bad Request",
                "text/plain",
                "Invalid dashboard action",
            );
        };
        let result = if self.demo {
            Ok(api::Output::Data(serde_json::json!({"demo":true})))
        } else {
            api::dispatch(request)
        };
        let value = match result {
            Ok(api::Output::Data(v)) => v,
            Ok(api::Output::Screen(stream, size)) => return watch(s, stream, size),
            Err(e) => serde_json::json!({"error":e.message,"hint":e.hint}),
        };
        reply(&mut s, "200 OK", "application/json", &value.to_string())
    }
}

// Send plain screen text only. Never pass terminal control sequences to the browser.
fn watch(
    mut browser: TcpStream,
    mut guest: std::os::unix::net::UnixStream,
    size: pocket_proto::guest::PtySize,
) -> io::Result<()> {
    use pocket_proto::{frame::recv, guest::AttachOut};
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    write!(
        browser,
        "HTTP/1.1 200 OK\r\n{POLICY}Content-Type: application/x-ndjson\r\n\r\n"
    )?;
    let end = guest.try_clone()?;
    std::thread::scope(|scope| {
        let (tx, rx) = sync_channel(4);
        scope.spawn(move || {
            while let Ok(Some(AttachOut::Data(d))) = recv::<_, AttachOut>(&mut guest) {
                if tx.send(d).is_err() {
                    break;
                }
            }
        });
        let mut parser = vt100::Parser::new(size.rows, size.cols, 0);
        let mut last = Instant::now();
        let mut dirty = false;
        loop {
            match rx.recv_timeout(Duration::from_millis(150)) {
                Ok(d) => {
                    parser.process(&d);
                    dirty = true;
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if dirty && last.elapsed() >= Duration::from_millis(150) {
                if writeln!(browser, "{}", serde_json::json!(parser.screen().contents())).is_err() {
                    break;
                }
                dirty = false;
                last = Instant::now();
            } else if last.elapsed() >= Duration::from_secs(1) {
                if writeln!(browser).is_err() {
                    break;
                }
                last = Instant::now();
            }
        }
        let _ = end.shutdown(std::net::Shutdown::Both);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(raw: &str) -> bool {
        let server = Server {
            host: "127.0.0.1:4242".into(),
            origin: "http://127.0.0.1:4242".into(),
            key: "private".into(),
            demo: false,
        };
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        assert!(req.parse(raw.as_bytes()).unwrap().is_complete());
        server.route(&req).is_some()
    }

    #[test]
    fn only_local_authenticated_json_posts_reach_the_daemon() {
        let request = "POST /api HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nOrigin: http://127.0.0.1:4242\r\nX-Pocket-Key: private\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n";
        assert!(allowed(request));
        for (old, new) in [
            ("POST", "GET"),
            ("Host: 127.0.0.1", "Host: other.test"),
            ("http://127.0.0.1:4242", "http://127.0.0.1:1234"),
            ("Origin:", "Other:"),
            ("private", "wrong"),
            ("X-Pocket-Key", "Missing"),
            ("application/json", "text/plain"),
            ("Length: 8", "Length: 4097"),
            ("Length: 8", "Length: 8\r\nTransfer-Encoding: chunked"),
            ("Length: 8", "Length: 8\r\nContent-Length: 8"),
            ("Length: 8", "Length: 8\r\nOrigin: null"),
        ] {
            assert!(!allowed(&request.replace(old, new)), "accepted {new}");
        }
        assert!(!allowed(
            "GET /demo.js HTTP/1.1\r\nHost: 127.0.0.1:4242\r\n\r\n"
        ));
    }

    #[test]
    fn no_browser_supplied_paths_commands_or_arbitrary_rpc() {
        for bad in [
            r#"{"op":"create","name":"test","project":true,"folder":"/home"}"#,
            r#"{"op":"pocket","id":"a","action":"shell","argv":["whoami"]}"#,
            r#"{"op":"pocket","id":"a","action":"remove"}"#,
            r#"{"op":"shutdown"}"#,
        ] {
            assert!(serde_json::from_str::<api::Call>(bad).is_err());
        }
    }
}
