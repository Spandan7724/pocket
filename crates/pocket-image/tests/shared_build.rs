use std::path::Path;
use std::process::Command;

use pocket_image::oci::build_erofs_from_tar;

/// Daemons that share a preset cache may build the same layer at the same time.
#[test]
fn the_same_image_can_be_built_together() {
    let dir = std::env::temp_dir().join(format!("pocket-shared-build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::create_dir_all(dir.join("cache")).unwrap();
    std::fs::write(dir.join("tree/big"), vec![7u8; 24 << 20]).unwrap();
    let tar = dir.join("layer.tar");
    let st = Command::new("tar")
        .arg("-C")
        .arg(dir.join("tree"))
        .arg("-cf")
        .arg(&tar)
        .arg(".")
        .status()
        .unwrap();
    assert!(st.success());
    // Whole images differ: mkfs.erofs writes the time of the build into them.
    let is_whole = |image: &Path| {
        let to = image.with_extension("files");
        let o = Command::new("fsck.erofs")
            .arg(format!("--extract={}", to.display()))
            .arg(image)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        let st = Command::new("diff")
            .arg("-r")
            .args([&dir.join("tree"), &to])
            .status()
            .unwrap();
        assert!(st.success(), "{} holds other files", image.display());
        std::fs::remove_dir_all(to).unwrap();
    };
    let build = |out: &Path| build_erofs_from_tar(Path::new("mkfs.erofs"), &tar, out);
    let alone = dir.join("alone.erofs");
    build(&alone).unwrap();
    is_whole(&alone);
    let out = dir.join("cache/layer.erofs");
    let start = std::sync::Barrier::new(6);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                start.wait();
                build(&out).unwrap();
            });
        }
    });
    is_whole(&out);
    let size = |p: &Path| std::fs::metadata(p).unwrap().len();
    assert_eq!(size(&out), size(&alone));
    let left = std::fs::read_dir(dir.join("cache")).unwrap().count();
    assert_eq!(left, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
