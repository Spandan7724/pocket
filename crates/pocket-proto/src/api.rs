//! The JSON API for programs (CONTRACTS.md §2b): one object per line on `api.sock`. Requests
//! carry an id that their events and their answer repeat.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::rpc::RpcError;

/// Bump on every change that an older client or an older pocketd would not understand.
pub const API_VERSION: u32 = 1;
/// Longest request, without its line end.
pub const MAX_LINE: usize = 1 << 20;
/// Longest piece of file contents.
pub const MAX_PIECE: usize = 1 << 20;
const MAX_ARGS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum Command {
    /// A line for a shell.
    Line(String),
    Args(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Create {
    /// A saved VM, or an image from a registry; without one, pocket's own.
    pub image: Option<String>,
    pub name: Option<String>,
    pub cpus: Option<u8>,
    pub memory: Option<String>,
    pub disk: Option<String>,
    /// It is deleted this long after it was made, kept or not.
    pub timeout_ms: Option<u64>,
    pub keep: bool,
    pub net: Option<String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub secrets: Vec<String>,
    pub logins: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Hello {
        version: u32,
    },
    Create {
        #[serde(default)]
        options: Box<Create>,
    },
    /// A VM that exists. One that ends with its program is only for that program.
    Connect {
        vm: String,
    },
    /// Answered when the command ends; its output comes before as events.
    Run {
        vm: String,
        command: Command,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        root: bool,
        /// Its input stays open for `input`.
        #[serde(default)]
        stdin: bool,
        /// It goes on when the connection closes; otherwise it is killed.
        #[serde(default)]
        keep_running: bool,
    },
    /// Input for the command of request `to`. Answered when the VM has taken it.
    Input {
        to: u64,
        /// Base64.
        #[serde(default)]
        data: String,
        #[serde(default)]
        end: bool,
    },
    Signal {
        to: u64,
        signal: i32,
    },
    /// Contents follow the line, in pieces.
    Write {
        vm: String,
        path: String,
    },
    /// Contents come before the answer, in pieces.
    Read {
        vm: String,
        path: String,
    },
    Upload {
        vm: String,
        from: String,
        to: String,
    },
    Download {
        vm: String,
        from: String,
        to: String,
    },
    Port {
        vm: String,
        port: u16,
        #[serde(default)]
        host: Option<u16>,
        /// How long to wait until something listens there.
        #[serde(default)]
        wait_ms: u64,
    },
    Save {
        vm: String,
        name: String,
    },
    Remove {
        vm: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: u64,
    pub op: Op,
}

/// Why a line is no request, and its id if it has one.
#[derive(Debug, Clone, PartialEq)]
pub struct Bad {
    pub id: u64,
    pub why: String,
    /// What follows may be the contents of a file, which must never be taken for requests.
    pub lost: bool,
}

pub fn parse(line: &[u8]) -> Result<Request, Bad> {
    let bad = |id, why: String| Bad {
        id,
        why,
        lost: true,
    };
    if line.len() > MAX_LINE {
        return Err(bad(0, format!("a request has at most {MAX_LINE} bytes")));
    }
    let v: Value = serde_json::from_slice(line).map_err(|e| bad(0, e.to_string()))?;
    let Value::Object(mut m) = v else {
        return Err(bad(0, "a request is a JSON object".into()));
    };
    let id = m.remove("id").and_then(|v| v.as_u64());
    let id = id.ok_or_else(|| bad(0, "a request needs a number as `id`".into()))?;
    let lost = m
        .get("op")
        .and_then(Value::as_str)
        .is_none_or(|op| op == "write");
    let bad = |why| Bad { id, why, lost };
    let op: Op = serde_json::from_value(Value::Object(m)).map_err(|e| bad(e.to_string()))?;
    op.check().map_err(|why| bad(why.into()))?;
    Ok(Request { id, op })
}

fn no_nul<'a>(all: impl IntoIterator<Item = &'a String>) -> bool {
    all.into_iter().all(|s| !s.contains('\0'))
}

fn env_ok(env: &BTreeMap<String, String>) -> Result<(), &'static str> {
    let name = |k: &String| !k.is_empty() && !k.contains(['=', '\0']);
    if !env.keys().all(name) || !no_nul(env.values()) {
        return Err("a name in `env` is empty or has `=`, or something in it has a NUL");
    }
    Ok(())
}

impl Op {
    fn check(&self) -> Result<(), &'static str> {
        match self {
            Op::Create { options } => {
                env_ok(&options.env)?;
                if options.timeout_ms == Some(0) {
                    return Err("`timeout` is 0");
                }
            }
            Op::Run {
                command, cwd, env, ..
            } => {
                env_ok(env)?;
                let args = match command {
                    Command::Line(l) => std::slice::from_ref(l),
                    Command::Args(a) => a,
                };
                if args.first().is_none_or(String::is_empty) {
                    return Err("the command is empty");
                }
                if args.len() > MAX_ARGS {
                    return Err("the command has too many arguments");
                }
                if !no_nul(args) || !no_nul(cwd) {
                    return Err("the command has a NUL");
                }
            }
            Op::Write { path, .. } | Op::Read { path, .. } if path.contains('\0') => {
                return Err("the path has a NUL");
            }
            Op::Port { port, host, .. } if *port == 0 || *host == Some(0) => {
                return Err("port 0");
            }
            Op::Signal { signal, .. } if !(1..=64).contains(signal) => {
                return Err("no such signal");
            }
            _ => {}
        }
        Ok(())
    }
}

fn line(v: Value) -> Vec<u8> {
    let mut b = v.to_string().into_bytes();
    b.push(b'\n');
    b
}

pub fn answer(id: u64, result: Value) -> Vec<u8> {
    line(json!({ "id": id, "result": result }))
}

pub fn failure(id: u64, e: &RpcError) -> Vec<u8> {
    line(json!({
        "id": id,
        "error": { "code": e.code.name(), "message": e.message, "hint": e.hint },
    }))
}

/// `data`: text for `progress`, base64 for `stdout` and `stderr`.
pub fn event(id: u64, name: &str, data: &str) -> Vec<u8> {
    line(json!({ "id": id, "event": name, "data": data }))
}

/// A piece of file contents: its length in four bytes, then itself. An empty one is the end.
pub fn piece(data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + data.len());
    b.extend((data.len() as u32).to_be_bytes());
    b.extend(data);
    b
}

pub fn piece_len(head: [u8; 4]) -> Option<usize> {
    Some(u32::from_be_bytes(head) as usize).filter(|n| *n <= MAX_PIECE)
}

/// How a command starts: with the `PATH` of a login shell, and a line in bash if there is one.
/// What an image's profile prints is not the command's output.
pub fn argv(command: Command) -> Vec<String> {
    const PROFILE: &str = "[ -r /etc/profile ] && . /etc/profile >/dev/null 2>&1 </dev/null; ";
    let (script, args) = match command {
        Command::Line(l) => (
            "if command -v bash >/dev/null 2>&1; then exec bash -c \"$1\"; else exec sh -c \"$1\"; fi",
            vec![l],
        ),
        Command::Args(a) => ("exec \"$@\"", a),
    };
    let mut v = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("{PROFILE}{script}"),
        "sh".into(),
    ];
    v.extend(args);
    v
}

/// For the fuzzer: whatever a line holds, it is a request or a named mistake, and what is sent
/// back is one line.
#[doc(hidden)]
pub fn fuzz(data: &[u8]) {
    match parse(data) {
        Ok(r) => {
            if let Op::Run { command, .. } = r.op {
                assert!(argv(command).len() > 4);
            }
        }
        Err(b) => {
            let out = event(b.id, "progress", &b.why);
            assert_eq!(out.iter().filter(|c| **c == b'\n').count(), 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(s: &str) -> Result<Op, String> {
        parse(s.as_bytes()).map(|r| r.op).map_err(|b| b.why)
    }

    #[test]
    fn requests_are_read_and_mistakes_are_named() {
        let r = parse(br#"{"id":3,"op":"run","vm":"a","command":"ls | wc"}"#).unwrap();
        assert_eq!(r.id, 3);
        let Op::Run { command, stdin, .. } = r.op else {
            panic!()
        };
        assert_eq!((command, stdin), (Command::Line("ls | wc".into()), false));
        assert_eq!(
            op(r#"{"id":1,"op":"create"}"#),
            Ok(Op::Create {
                options: Default::default()
            })
        );
        for (line, part) in [
            (
                r#"{"id":1,"op":"create","options":{"memmory":"4G"}}"#,
                "memmory",
            ),
            (
                r#"{"id":1,"op":"run","vm":"a","command":"x","tty":true}"#,
                "tty",
            ),
            (r#"{"id":1,"op":"run","vm":"a","command":""}"#, "empty"),
            (r#"{"id":1,"op":"run","vm":"a","command":[]}"#, "empty"),
            (
                r#"{"id":1,"op":"run","vm":"a","command":"a\u0000b"}"#,
                "NUL",
            ),
            (
                r#"{"id":1,"op":"run","vm":"a","command":"a","env":{"A=B":"c"}}"#,
                "env",
            ),
            (r#"{"id":1,"op":"write","vm":"a","path":"a\u0000b"}"#, "NUL"),
            (r#"{"id":1,"op":"port","vm":"a","port":0}"#, "port 0"),
            (r#"{"id":1,"op":"port","vm":"a","port":70000}"#, "70000"),
            (r#"{"id":1,"op":"signal","to":1,"signal":0}"#, "signal"),
            (r#"{"id":1,"op":"format_disk"}"#, "format_disk"),
            (r#"{"op":"hello","version":1}"#, "`id`"),
            (r#"{"id":-1,"op":"hello","version":1}"#, "`id`"),
            ("[1]", "object"),
            ("{", "EOF"),
        ] {
            let e = op(line).unwrap_err();
            assert!(e.contains(part), "{line}: {e}");
        }
        // The answer can name the request although it is wrong.
        assert_eq!(parse(br#"{"id":9,"op":"x"}"#).unwrap_err().id, 9);
    }

    #[test]
    fn very_long_and_very_deep_requests_are_refused() {
        assert!(op(&format!("\"{}\"", "a".repeat(MAX_LINE))).is_err());
        assert!(op(&format!("{{\"id\":1,\"op\":{}", "[".repeat(500_000))).is_err());
    }

    #[test]
    fn a_text_is_a_line_for_a_shell_and_a_list_is_passed_as_it_is() {
        let one = argv(Command::Line("a && b".into()));
        assert!(one[2].ends_with("fi") && one[2].contains("bash -c \"$1\""));
        assert_eq!(one[4..], ["a && b"]);
        let two = argv(Command::Args(vec!["echo".into(), "$x;".into()]));
        assert!(two[2].ends_with("exec \"$@\""));
        assert_eq!(two[4..], ["echo", "$x;"]);
    }
}
