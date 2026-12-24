use pocket_image::disk::create_pocket_disk;

/// The first VMs of an installation may be made at the same time.
#[test]
fn the_first_disks_can_be_made_together() {
    let dir = std::env::temp_dir().join(format!("pocket-first-disks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for i in 0..8 {
            let (dir, start) = (&dir, &start);
            s.spawn(move || {
                start.wait();
                let disk = dir.join(format!("{i}.raw"));
                create_pocket_disk(&dir.join("templates"), 1 << 30, &disk).unwrap();
                assert_eq!(std::fs::metadata(disk).unwrap().len(), 1 << 30);
            });
        }
    });
    let left: Vec<_> = std::fs::read_dir(dir.join("templates"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
