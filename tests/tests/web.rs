//! Drive the same authenticated HTTP endpoints as the browser, in isolated XDG dirs.
use pocket_tests::{cli::Env, kvm_or_skip};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use std::time::Duration;

struct Dashboard {
    child: Child,
    host: String,
    key: String,
}
impl Drop for Dashboard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Dashboard {
    fn start(env: &Env) -> Self {
        let mut child = env
            .cmd("pocket")
            .args(["web", "--json"])
            .current_dir(env.root.join("project"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let link =
            serde_json::Deserializer::from_reader(BufReader::new(child.stdout.take().unwrap()))
                .into_iter::<Value>()
                .next()
                .unwrap()
                .unwrap();
        let (host, key) = link["url"]
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#")
            .unwrap();
        assert!(host.starts_with("127.0.0.1:"));
        Self {
            child,
            host: host.into(),
            key: key.into(),
        }
    }
    fn open(&self, body: Value) -> BufReader<TcpStream> {
        let mut s = TcpStream::connect(&self.host).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(180))).unwrap();
        let body = body.to_string();
        write!(s,"POST /api HTTP/1.1\r\nHost: {0}\r\nOrigin: http://{0}\r\nX-Pocket-Key: {1}\r\nContent-Type: application/json\r\nContent-Length: {2}\r\n\r\n{body}", self.host,self.key,body.len()).unwrap();
        let mut reader = BufReader::new(s);
        let mut lines = (&mut reader).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "HTTP/1.1 200 OK");
        for line in lines {
            if line.unwrap().is_empty() {
                break;
            }
        }
        reader
    }
    fn call(&self, body: Value) -> Value {
        let value: Value = serde_json::from_reader(self.open(body)).unwrap();
        assert!(value.get("error").is_none(), "{value}");
        value
    }
}

#[test]
fn watch_an_isolated_shell_then_pause_and_resume() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("web", a.system.parent().unwrap()).set("POCKET_IDLE_PAUSE", "never");
    let dir = env.root.join("project");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("pocket.toml"),
        "version = 1\n[sandbox]\npreset = \"base\"\n[network]\nprofile = \"offline\"\n",
    )
    .unwrap();
    let ui = Dashboard::start(&env);
    let list = || ui.call(json!({"op":"list"}));
    assert_eq!(list()["pockets"], json!([]));
    env.ok(&[
        "new",
        "web-check",
        "--preset",
        "test",
        "--no-repo",
        "--detach",
        "--",
        "sh",
        "-c",
        "echo browser-proof; sleep 120",
    ]);
    let p = &list()["pockets"][0];
    assert_eq!(p["state"], "running");
    let id = &p["id"];
    let action = |name: &str| ui.call(json!({"op":"pocket","id":id,"action":name}));
    let session = &action("sessions")[0]["name"];
    let mut screen = ui
        .open(json!({"op":"watch","id":id,"session":session}))
        .lines();
    assert!(
        screen
            .by_ref()
            .take(6)
            .any(|line| line.unwrap().contains("browser-proof"))
    );
    drop(screen);
    assert!(action("ports").is_array());
    assert!(action("network").is_array());
    assert!(action("shell")["name"].is_string());
    action("pause");
    assert_eq!(list()["pockets"][0]["state"], "paused");
    let denied: Value =
        serde_json::from_reader(ui.open(json!({"op":"pocket","id":id,"action":"sessions"})))
            .unwrap();
    assert!(denied["error"].is_string());
    assert_eq!(list()["pockets"][0]["state"], "paused");
    action("resume");
    assert_eq!(list()["pockets"][0]["state"], "running");
    action("stop");
    assert_eq!(list()["pockets"][0]["state"], "stopped");

    let created = ui.call(json!({"op":"create","name":"project-copy","project":true}));
    let project = &created["id"];
    let all = list();
    let copied = all["pockets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == *project)
        .unwrap();
    assert_eq!(copied["profile"], "offline");
    env.ok(&[
        "exec",
        "project-copy",
        "--",
        "sh",
        "-c",
        "echo inside > check.txt",
    ]);
    let changes = ui.call(json!({"op":"pocket","id":project,"action":"changes"}));
    assert!(changes["diff"].as_str().unwrap().contains("+inside"));
    assert!(!dir.join("check.txt").exists());
}
