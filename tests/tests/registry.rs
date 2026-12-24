//! Pulling from registries that rate-limit, disappear or lie (red CI since 072efb7).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pocket_image::oci::{ImageError, ImageStore};
use pocket_tests::registry::{Content, Mood, Registry, image, start};
use pocket_tests::scratch_dir;

fn store(dir: &Path, hub: &[&Registry]) -> ImageStore {
    ImageStore {
        docker_hub: hub.iter().map(|r| r.host()).collect(),
        ..ImageStore::new(dir.join("images"), dir.join("blobs"), "mkfs.erofs".into())
    }
}

fn setup(name: &str) -> (PathBuf, Content) {
    let dir = scratch_dir(name);
    let c = image(&dir, &[("etc/hello", "hi\n")]);
    (dir, c)
}

#[test]
fn a_limited_registry_is_replaced_by_the_next_source() {
    let (dir, c) = setup("reg-limited");
    let hub = start(c.clone(), Mood::Limited);
    let mirror = start(c.clone(), Mood::Fine);
    let t = Instant::now();
    let img = store(&dir, &[&hub, &mirror])
        .pull("ubuntu:26.04", &|_| {})
        .unwrap();
    assert_eq!(img.digest, c.manifest);
    assert!(img.path.exists());
    assert!(hub.hits() > 0);
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "waited on the limited registry although another one works: {:?}",
        t.elapsed()
    );
}

#[test]
fn every_source_limited_for_a_while_still_succeeds() {
    let (dir, c) = setup("reg-both");
    let hub = start(c.clone(), Mood::LimitedFor(3));
    let mirror = start(c.clone(), Mood::LimitedFor(3));
    let img = store(&dir, &[&hub, &mirror])
        .pull("ubuntu:26.04", &|_| {})
        .unwrap();
    assert_eq!(img.digest, c.manifest);
}

#[test]
fn a_registry_without_mirrors_is_retried() {
    let (dir, c) = setup("reg-single");
    let reg = start(c.clone(), Mood::LimitedFor(2));
    let img = store(&dir, &[])
        .pull(&format!("{}/team/app:1", reg.host()), &|_| {})
        .unwrap();
    assert_eq!(img.digest, c.manifest);
    assert!(reg.hits() > 2);
}

#[test]
fn a_mirror_that_lacks_the_image_is_skipped_but_the_hub_is_believed() {
    let (dir, c) = setup("reg-missing");
    let limited_once = start(c.clone(), Mood::LimitedFor(1));
    let empty = start(c.clone(), Mood::Missing);
    let img = store(&dir, &[&limited_once, &empty])
        .pull("someone/tool:1", &|_| {})
        .unwrap();
    assert_eq!(img.digest, c.manifest);

    let hub = start(c.clone(), Mood::Missing);
    let mirror = start(c, Mood::Fine);
    let e = store(&scratch_dir("reg-missing-2"), &[&hub, &mirror])
        .pull("someone/tool:1", &|_| {})
        .unwrap_err();
    assert!(e.to_string().contains("404"), "{e}");
    assert_eq!(mirror.hits(), 0);
}

#[test]
fn a_changed_blob_is_refused_from_any_source() {
    let (dir, c) = setup("reg-corrupt");
    let hub = start(c.clone(), Mood::Limited);
    let mirror = start(c, Mood::Corrupt);
    let s = store(&dir, &[&hub, &mirror]);
    let e = s.pull("ubuntu:26.04", &|_| {}).unwrap_err();
    assert!(matches!(e, ImageError::Digest { .. }), "{e}");
    let left = std::fs::read_dir(&s.blobs_dir).unwrap().count();
    assert_eq!(left, 0, "a refused blob stayed in the cache");
}

#[test]
fn a_dropped_connection_is_retried() {
    let (dir, c) = setup("reg-cuts");
    let reg = start(c.clone(), Mood::Cuts(2));
    let img = store(&dir, &[&reg]).pull("ubuntu:26.04", &|_| {}).unwrap();
    assert_eq!(img.digest, c.manifest);
}
