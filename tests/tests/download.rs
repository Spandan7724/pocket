//! S10: the base system from a download address, against a local server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

/// Serves a folder. After `most` more bytes of contents it hangs up on everybody.
struct Server {
    url: String,
    /// (path, start) of every request.
    asked: Arc<Mutex<Vec<(String, u64)>>>,
    most: Arc<AtomicU64>,
    /// Waits after each 64 KiB.
    pause_ms: Arc<AtomicU64>,
}

fn serve(folder: PathBuf) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = Server {
        url: format!("http://{}/files/", l.local_addr().unwrap()),
        asked: Default::default(),
        most: Arc::new(AtomicU64::new(u64::MAX)),
        pause_ms: Default::default(),
    };
    let (asked, most, pause) = (s.asked.clone(), s.most.clone(), s.pause_ms.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let (folder, asked) = (folder.clone(), asked.clone());
            let (most, pause) = (most.clone(), pause.clone());
            std::thread::spawn(move || {
                let _ = answer(c, &folder, &asked, &most, &pause);
            });
        }
    });
    s
}

fn answer(
    mut c: TcpStream,
    folder: &Path,
    asked: &Mutex<Vec<(String, u64)>>,
    most: &AtomicU64,
    pause: &AtomicU64,
) -> std::io::Result<()> {
    let (mut path, mut from) = (String::new(), 0u64);
    for line in BufReader::new(c.try_clone()?).lines() {
        let line = line?;
        if let Some(p) = line.strip_prefix("GET /files/") {
            path = p.split(' ').next().unwrap().to_string();
        } else if let Some(r) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
            from = r.trim_end_matches('-').parse().unwrap();
        } else if line.is_empty() {
            break;
        }
    }
    asked.lock().unwrap().push((path.clone(), from));
    if most.load(Ordering::SeqCst) == 0 {
        return Ok(());
    }
    let Ok(body) = std::fs::read(folder.join(&path)) else {
        return c.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    };
    let part = &body[from as usize..];
    write!(
        c,
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nContent-Range: bytes {from}-{}/{}\r\nConnection: close\r\n\r\n",
        if from > 0 {
            "206 Partial Content"
        } else {
            "200 OK"
        },
        part.len(),
        body.len() - 1,
        body.len()
    )?;
    for p in part.chunks(64 << 10) {
        if most.load(Ordering::SeqCst) < p.len() as u64 {
            most.store(0, Ordering::SeqCst);
            return Ok(());
        }
        most.fetch_sub(p.len() as u64, Ordering::SeqCst);
        c.write_all(p)?;
        std::thread::sleep(Duration::from_millis(pause.load(Ordering::SeqCst)));
    }
    Ok(())
}

fn run(c: &mut Command) -> Vec<u8> {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{o:?}");
    o.stdout
}

fn new_key(at: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    run(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ed25519", "-out"])
        .arg(at));
    // The key itself is the end of its DER form.
    let script = "openssl pkey -in \"$0\" -pubout -outform DER | tail -c 32 | base64 -w0";
    let key = run(Command::new("sh").args(["-c", script]).arg(at.as_os_str()));
    assert!(!at.as_os_str().as_bytes().is_empty());
    String::from_utf8(key).unwrap()
}

struct Setup {
    env: Env,
    files: PathBuf,
    server: Server,
    pem: PathBuf,
    image: PathBuf,
    version: String,
    images: PathBuf,
}

/// The small test system plays the base of this pocket's version.
fn setup(tag: &str) -> Option<Setup> {
    let a = kvm_or_skip()?;
    let version = "d".repeat(64);
    let env = Env::new(tag, a.system.parent().unwrap())
        .set("POCKET_PRESET_CACHE", "")
        .set("POCKETD_TEST_BASE_KEY", &version);
    let files = env.root.join("files");
    std::fs::create_dir_all(&files).unwrap();
    let pem = env.root.join("key.pem");
    let key = new_key(&pem);
    let server = serve(files.clone());
    let text = format!("[downloads]\nurl = \"{}\"\nkey = \"{key}\"\n", server.url);
    std::fs::write(env.config(), text).unwrap();
    let s = Setup {
        images: env.root.join("data/pocket/images"),
        image: a.base.clone(),
        env,
        files,
        server,
        pem,
        version,
    };
    s.publish(&s.image, &s.pem);
    Some(s)
}

impl Setup {
    fn publish(&self, image: &Path, pem: &Path) {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist/image.sh");
        run(Command::new(script)
            .env("LEVEL", "3")
            .arg(image)
            .args(["base", &self.version, std::env::consts::ARCH])
            .args([pem, &self.files]));
    }

    fn file(&self, name: &str) -> PathBuf {
        let version = format!("base/{}/{}", &self.version[..16], std::env::consts::ARCH);
        self.files.join(version).join(name)
    }

    /// Fails without a new image, and without asking anybody else.
    fn refused(&self, why: &str) {
        let o = self.env.pocket(&["pull", "base"]);
        let said = String::from_utf8_lossy(&o.stderr).replace("\n  │ ", " ");
        assert!(!o.status.success(), "{why}: {said}");
        assert!(said.contains(why), "{why}: {said}");
        assert!(!said.contains("pulling"), "{said}");
        assert_eq!(self.bases(), 0, "{why}");
    }

    fn bases(&self) -> usize {
        std::fs::read_dir(&self.images).map_or(0, |d| {
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().contains("base"))
                .count()
        })
    }

    fn starts(&self) -> Vec<u64> {
        let l = self.server.asked.lock().unwrap();
        l.iter()
            .filter(|(p, _)| p.ends_with(".zst"))
            .map(|(_, from)| *from)
            .collect()
    }
}

#[test]
fn the_base_is_downloaded_and_goes_on_after_an_interruption() {
    let Some(s) = setup("dl-resume") else { return };
    let size = std::fs::metadata(s.file("base.erofs.zst")).unwrap().len();
    // The server goes away in the middle, and stays away.
    s.server.most.store(size / 2, Ordering::SeqCst);
    let o = s.env.pocket(&["pull", "base"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success());
    assert!(
        said.contains("broke off") && said.contains("run the command again"),
        "{said}"
    );
    assert_eq!(s.bases(), 0);

    // It is back, and slow; now pocketd is killed.
    let before = s.starts().len();
    s.server.most.store(u64::MAX, Ordering::SeqCst);
    s.server.pause_ms.store(100, Ordering::SeqCst);
    let mut c = s.env.cmd("pocket").args(["pull", "base"]).spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while s.starts().len() == before {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(700));
    // SAFETY: plain kill(2) on the daemon of this test.
    unsafe { libc::kill(s.env.daemon_pid(), libc::SIGKILL) };
    assert!(!c.wait().unwrap().success());

    s.server.pause_ms.store(0, Ordering::SeqCst);
    let said = s.env.pocket(&["pull", "base"]);
    let text = String::from_utf8_lossy(&said.stderr).into_owned();
    assert!(said.status.success(), "{text}");
    let starts = s.starts();
    assert_eq!(starts[0], 0);
    assert!(starts[before] > 0, "{starts:?}");
    assert!(starts.last().unwrap() > &starts[before], "{starts:?}");
    assert_eq!(s.bases(), 1);
    let left = std::fs::read_dir(s.env.root.join("cache/pocket/blobs")).map_or(0, |d| d.count());
    assert_eq!(left, 0, "the packed file is not kept");

    // It is a base like any other, and asked for once.
    s.env.ok(&["new", "vm", "--no-files", "--detach"]);
    let os = s.env.ok(&["exec", "vm", "--", "cat", "/etc/os-release"]);
    assert!(os.contains("Alpine"), "{os}");
    assert_eq!(s.starts().len(), starts.len());
}

#[test]
fn a_changed_file_or_a_bad_signature_is_refused() {
    let Some(s) = setup("dl-bad") else { return };
    let (file, manifest) = (s.file("base.erofs.zst"), s.file("manifest.json"));
    let good = std::fs::read(&file).unwrap();
    let mut bad = good.clone();
    let middle = bad.len() / 2;
    bad[middle] ^= 1;
    for changed in [bad, [&good[..], b"more"].concat()] {
        std::fs::write(&file, changed).unwrap();
        s.refused("the file is not the one that was signed");
    }
    std::fs::write(&file, &good).unwrap();

    // The description fits a changed file, but nobody signed it.
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, text.replace("\"size\":", "\"size\":1")).unwrap();
    s.refused("no valid signature");
    std::fs::write(&manifest, &text).unwrap();
    std::fs::remove_file(s.file("manifest.json.sig")).unwrap();
    s.refused("no signature");
    // Signed with another key.
    let other = s.env.root.join("other.pem");
    new_key(&other);
    s.publish(&s.image, &other);
    s.refused("no valid signature");

    // Right again, it works, with nothing left of the others.
    s.publish(&s.image, &s.pem);
    s.env.ok(&["pull", "base"]);
    assert_eq!(s.bases(), 1);
}

/// An address without this version, or without a server, does not keep anyone from working.
#[test]
fn without_a_download_the_base_is_built_here() {
    let Some(s) = setup("dl-none") else { return };
    std::fs::remove_dir_all(&s.files).unwrap();
    let begins = |why: &str| {
        let mut c = s.env.cmd("pocket");
        let mut c = c
            .args(["pull", "base"])
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        let mut r = BufReader::new(c.stderr.take().unwrap());
        while !said.contains("pulling docker.io/library/ubuntu") {
            let mut b = [0; 256];
            let n = r.read(&mut b).unwrap();
            assert!(n > 0, "{said}");
            said.push_str(&String::from_utf8_lossy(&b[..n]));
        }
        assert!(said.contains(why), "{said}");
        // The build itself is what `layers.rs` tests.
        c.kill().unwrap();
        c.wait().unwrap();
        s.env.ok(&["daemon", "stop"]);
    };
    begins("no ready-made base system for this version");
    s.server.most.store(0, Ordering::SeqCst);
    begins("cannot be downloaded");

    // Switched off, it stays off when the file has a mistake elsewhere.
    let asked = s.server.asked.lock().unwrap().len();
    for (text, why) in [
        (
            "[vm]\ncpus = = 2\n[downloads]\nurl = \"off\"\n",
            "cannot read the settings",
        ),
        ("[downloads]\nurl = false\n", "a text in quotes"),
        ("downloads = \"off\"\n", "a table is expected"),
    ] {
        std::fs::write(s.env.config(), text).unwrap();
        s.refused(why);
    }
    assert_eq!(s.server.asked.lock().unwrap().len(), asked);
    std::fs::write(s.env.config(), "[downloads]\nurl = \"off\"\n").unwrap();
    begins("");
}
