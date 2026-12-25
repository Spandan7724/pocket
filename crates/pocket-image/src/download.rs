//! Large files from our own download address: they go on where they broke off, and only a file
//! with the expected content is ever used.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::oci::{ImageError, hex, http, io_err};

/// In a row, without a single new byte in between.
const TRIES: u32 = 5;
const STALLED: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// For all of a small file.
const SMALL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .user_agent(concat!("pocket/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// The body of an answer. It is read in a thread of its own, for a connection can go silent
/// without ever ending; that is an error here.
pub(crate) struct Body {
    rx: Receiver<io::Result<Vec<u8>>>,
    left: io::Cursor<Vec<u8>>,
    ended: bool,
}

pub(crate) fn body(resp: ureq::http::Response<ureq::Body>) -> Body {
    let (tx, rx) = sync_channel(8);
    std::thread::spawn(move || {
        let mut r = resp.into_body().into_with_config().limit(u64::MAX).reader();
        loop {
            let mut buf = vec![0; 256 << 10];
            let got = r.read(&mut buf).map(|n| {
                buf.truncate(n);
                buf
            });
            let last = !matches!(&got, Ok(b) if !b.is_empty());
            if tx.send(got).is_err() || last {
                return;
            }
        }
    });
    Body {
        rx,
        left: Default::default(),
        ended: false,
    }
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.left.read(buf)?;
            if n > 0 || self.ended || buf.is_empty() {
                return Ok(n);
            }
            let next = self.rx.recv_timeout(STALLED).map_err(|e| match e {
                RecvTimeoutError::Timeout => {
                    let s = STALLED.as_secs();
                    io::Error::new(io::ErrorKind::TimedOut, format!("nothing came for {s} s"))
                }
                RecvTimeoutError::Disconnected => io::Error::other("broke off"),
            })??;
            self.ended = next.is_empty();
            self.left = io::Cursor::new(next);
        }
    }
}

/// A small file, or `None` if the server has none of that name.
pub fn small(url: &str, most: u64) -> Result<Option<Vec<u8>>, ImageError> {
    let mut tries = 0;
    loop {
        tries += 1;
        let get = agent().get(url).config().timeout_recv_body(Some(SMALL));
        let e = match get.build().call() {
            Ok(mut r) => match r.status().as_u16() {
                200 => {
                    let body = r.body_mut().with_config().limit(most + 1).read_to_vec();
                    return body.map(Some).map_err(|e| http(url, e));
                }
                404 | 410 => return Ok(None),
                s if s < 500 && s != 429 => return Err(http(url, format!("HTTP {s}"))),
                s => http(url, format!("HTTP {s}")),
            },
            Err(e) => http(url, e),
        };
        if tries == 3 {
            return Err(e);
        }
        std::thread::sleep(Duration::from_secs(tries));
    }
}

/// What a file must be, as somebody trusted said.
#[derive(Debug, Clone)]
pub struct Expected {
    pub size: u64,
    /// Hex digits.
    pub sha256: String,
}

/// Downloads `url` to `to`, beginning with what an earlier try left there. After an error that
/// is worth another try, what came so far stays; a file with other content is removed.
pub fn file(
    url: &str,
    to: &Path,
    want: &Expected,
    progress: &dyn Fn(u64),
) -> Result<(), ImageError> {
    let mut failed = 0;
    loop {
        let before = have(to, want)?;
        progress(before);
        if before == want.size {
            return check(url, to, want);
        }
        let e = match part(url, to, before, want, progress) {
            Ok(()) => continue,
            Err(e) => e,
        };
        if !matches!(e, ImageError::Http { .. }) {
            return Err(e);
        }
        failed = if have(to, want)? > before {
            1
        } else {
            failed + 1
        };
        if failed == TRIES {
            return Err(e);
        }
        std::thread::sleep(Duration::from_secs(1 << (failed - 1)));
    }
}

/// How much is there already. More than there should be is worth nothing.
fn have(to: &Path, want: &Expected) -> Result<u64, ImageError> {
    match fs::metadata(to) {
        Ok(m) if m.len() <= want.size => Ok(m.len()),
        Ok(_) => fs::remove_file(to)
            .map(|()| 0)
            .map_err(io_err(to.display().to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(io_err(to.display().to_string())(e)),
    }
}

fn part(
    url: &str,
    to: &Path,
    from: u64,
    want: &Expected,
    progress: &dyn Fn(u64),
) -> Result<(), ImageError> {
    let mut req = agent().get(url);
    if from > 0 {
        req = req.header("Range", format!("bytes={from}-"));
    }
    let resp = req.call().map_err(|e| http(url, e))?;
    let mut at = match resp.status().as_u16() {
        206 if starts_at(&resp) == Some(from) => from,
        // It sends all of it, whatever was asked.
        200 => 0,
        s => return Err(http(url, format!("HTTP {s}"))),
    };
    let what = || to.display().to_string();
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(to)
        .map_err(io_err(what()))?;
    f.set_len(at).map_err(io_err(what()))?;
    f.seek(SeekFrom::Start(at)).map_err(io_err(what()))?;
    let mut r = body(resp);
    let mut buf = vec![0; 256 << 10];
    loop {
        let n = r.read(&mut buf).map_err(|e| http(url, e))?;
        if n == 0 {
            break;
        }
        at += n as u64;
        if at > want.size {
            drop(f);
            let _ = fs::remove_file(to);
            return Err(changed(url, want, format!("more than {} bytes", want.size)));
        }
        f.write_all(&buf[..n]).map_err(io_err(what()))?;
        progress(at);
    }
    if at < want.size {
        return Err(http(
            url,
            format!("ended after {at} of {} bytes", want.size),
        ));
    }
    f.sync_all().map_err(io_err(what()))
}

fn starts_at(r: &ureq::http::Response<ureq::Body>) -> Option<u64> {
    let v = r.headers().get("content-range")?.to_str().ok()?;
    v.strip_prefix("bytes ")?.split('-').next()?.parse().ok()
}

fn changed(url: &str, want: &Expected, actual: String) -> ImageError {
    ImageError::Digest {
        what: url.into(),
        expected: format!("sha256:{}", want.sha256),
        actual,
    }
}

fn check(url: &str, to: &Path, want: &Expected) -> Result<(), ImageError> {
    let mut f = File::open(to).map_err(io_err(to.display().to_string()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) => return Err(io_err(to.display().to_string())(e)),
        }
    }
    let actual = hex(&h.finalize());
    if actual.eq_ignore_ascii_case(&want.sha256) {
        return Ok(());
    }
    let _ = fs::remove_file(to);
    Err(changed(url, want, format!("sha256:{actual}")))
}

/// Unpacks a zstd file of `size` bytes when unpacked. `to` appears only when it is whole.
pub fn unpack(from: &Path, to: &Path, size: u64) -> Result<(), ImageError> {
    let shown = |p: &Path| p.display().to_string();
    // Others may be unpacking the same file for another data folder.
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let tmp = to.with_extension(format!("{}-{n}.unpacking", std::process::id()));
    drop_leftovers(to);
    let done = (|| {
        let f = BufReader::with_capacity(1 << 20, File::open(from).map_err(io_err(shown(from)))?);
        let r = ruzstd::decoding::StreamingDecoder::new(f)
            .map_err(|e| ImageError::Manifest(format!("{}: {e}", shown(from))))?;
        let mut out = File::create(&tmp).map_err(io_err(shown(&tmp)))?;
        let n = io::copy(&mut r.take(size + 1), &mut out).map_err(io_err(shown(&tmp)))?;
        if n != size {
            let why = format!("{} unpacks to {n} bytes, not {size}", shown(from));
            return Err(ImageError::Manifest(why));
        }
        out.sync_all().map_err(io_err(shown(&tmp)))?;
        fs::rename(&tmp, to).map_err(io_err(shown(to)))
    })();
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done
}

/// Of processes that were killed while unpacking `to`.
fn drop_leftovers(to: &Path) {
    let (Some(dir), Some(name)) = (to.parent(), to.file_stem().and_then(|n| n.to_str())) else {
        return;
    };
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = e.file_name();
        let pid = file
            .to_str()
            .and_then(|f| f.strip_prefix(name)?.strip_prefix('.'))
            .and_then(|f| f.strip_suffix(".unpacking")?.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<u32>().ok());
        if pid.is_some_and(|p| !Path::new(&format!("/proc/{p}")).exists()) {
            let _ = fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn a_server_that_says_nothing_after_its_greeting_is_given_up() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/m", l.local_addr().unwrap());
        let held = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
            std::thread::sleep(Duration::from_secs(8));
        });
        let began = std::time::Instant::now();
        assert!(small(&url, 100).is_err());
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(held);
    }

    #[test]
    fn two_unpack_the_same_file_at_once() {
        let dir = std::env::temp_dir().join(format!("pocket-unpack-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("f.zst"), dir.join("base-1.erofs"));
        // A raw block of 100 KB: magic number, frame header, block header, contents.
        let body: Vec<u8> = (0..100_000u32).map(|n| (n / 251) as u8).collect();
        let mut packed = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58];
        packed.extend_from_slice(&((body.len() as u32) << 3 | 1).to_le_bytes()[..3]);
        packed.extend_from_slice(&body);
        fs::write(&from, &packed).unwrap();
        // Of a process that was killed; and what somebody else made.
        fs::write(dir.join("base-1.4294967294-0.unpacking"), "old").unwrap();
        fs::write(dir.join("base-10.4294967294-0.unpacking"), "other").unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..20 {
                        unpack(&from, &to, body.len() as u64).unwrap();
                        assert!(fs::read(&to).unwrap() == body);
                    }
                });
            }
        });
        let mut left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let want = ["base-1.erofs", "base-10.4294967294-0.unpacking", "f.zst"];
        assert_eq!(left, want);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Answers each request with the next of `answers`: status, whether it honours `Range`, and
    /// how many bytes until it hangs up. Returns the ranges asked for.
    fn server(
        content: Vec<u8>,
        answers: Vec<(u16, bool, usize)>,
    ) -> (String, Arc<Mutex<Vec<u64>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/f", l.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<u64>>> = Default::default();
        let log = asked.clone();
        std::thread::spawn(move || {
            for (status, ranges, most) in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut from = 0;
                for line in BufReader::new(s.try_clone().unwrap()).lines() {
                    let line = line.unwrap().to_ascii_lowercase();
                    if let Some(r) = line.strip_prefix("range: bytes=") {
                        from = r.trim_end_matches('-').parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                log.lock().unwrap().push(from);
                let (status, at) = match status {
                    200 if ranges && from > 0 => (206, from as usize),
                    s => (s, 0),
                };
                let body = &content[at.min(content.len())..];
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nContent-Range: bytes {at}-{}/{}\r\nConnection: close\r\n\r\n",
                    body.len(),
                    content.len() - 1,
                    content.len()
                );
                let _ = s.write_all(&body[..most.min(body.len())]);
            }
        });
        (url, asked)
    }

    fn expected(b: &[u8]) -> Expected {
        Expected {
            size: b.len() as u64,
            sha256: hex(&Sha256::digest(b)),
        }
    }

    fn content() -> Vec<u8> {
        (0..700_000u32).flat_map(|i| i.to_le_bytes()).collect()
    }

    fn folder(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pocket-dl-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_download_goes_on_where_it_broke_off() {
        let (d, c) = (folder("resume"), content());
        let to = d.join("f");
        let all = usize::MAX;
        let (url, asked) = server(
            c.clone(),
            vec![
                (200, true, 1_000_000),
                (503, true, 0),
                (200, true, 500_000),
                (200, true, all),
            ],
        );
        file(&url, &to, &expected(&c), &|_| {}).unwrap();
        assert!(fs::read(&to).unwrap() == c);
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked[0], 0);
        assert!(
            asked[1] > 0 && asked[1] == asked[2] && asked[3] > asked[2],
            "{asked:?}"
        );

        // By a later program, and from a server that always sends everything.
        fs::write(&to, &c[..1234]).unwrap();
        let (url, asked) = server(c.clone(), vec![(200, false, all)]);
        file(&url, &to, &expected(&c), &|_| {}).unwrap();
        assert!(fs::read(&to).unwrap() == c);
        assert_eq!(*asked.lock().unwrap(), [1234]);
        // Whole already: nothing is asked.
        file("http://127.0.0.1:1/f", &to, &expected(&c), &|_| {}).unwrap();
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_changed_file_is_refused_and_not_kept() {
        let (d, c) = (folder("changed"), content());
        let to = d.join("f");
        let want = expected(&c);
        let mut other = c.clone();
        other[2_000_000] ^= 1;
        let longer = [&c[..], b"x"].concat();
        for bad in [other.clone(), longer] {
            let (url, _) = server(bad, vec![(200, true, usize::MAX)]);
            let e = file(&url, &to, &want, &|_| {}).unwrap_err();
            assert!(matches!(e, ImageError::Digest { .. }), "{e}");
            assert!(!to.exists());
        }
        // The first part was from another file.
        fs::write(&to, &other[..2_500_000]).unwrap();
        let (url, _) = server(c.clone(), vec![(200, true, usize::MAX)]);
        assert!(file(&url, &to, &want, &|_| {}).is_err());
        assert!(!to.exists(), "the next try begins anew");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_server_that_is_gone_is_an_error_and_a_missing_file_is_none() {
        let (url, _) = server(vec![1], vec![(404, true, 0)]);
        assert_eq!(small(&url, 10).unwrap(), None);
        let (url, _) = server(vec![1; 100], vec![(200, true, 100)]);
        assert!(small(&url, 10).is_err(), "too long");
        let (url, _) = server(vec![7; 10], vec![(503, true, 0), (200, true, 10)]);
        assert_eq!(small(&url, 10).unwrap(), Some(vec![7; 10]));
    }

    #[test]
    fn only_whole_files_of_the_right_size_come_out() {
        let d = folder("unpack");
        // `printf 'hello pocket\n' | zstd -c`, which is stored without compression.
        let packed = b"\x28\xb5\x2f\xfd\x20\x0d\x69\x00\x00hello pocket\n";
        let (from, to) = (d.join("a.zst"), d.join("a"));
        fs::write(&from, packed).unwrap();
        unpack(&from, &to, 13).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"hello pocket\n");
        fs::remove_file(&to).unwrap();
        for size in [12, 14] {
            assert!(unpack(&from, &to, size).is_err());
        }
        fs::write(&from, &packed[..15]).unwrap();
        assert!(unpack(&from, &to, 13).is_err());
        assert_eq!(
            fs::read_dir(&d).unwrap().count(),
            1,
            "nothing half-made is left"
        );
        fs::remove_dir_all(d).unwrap();
    }
}
