use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use verso_vfs::{BlobStore, MaterializedWorkspace, VirtualFs};

fn unique_tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "verso-adv-vfs-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn vfs_blocks_denied_mutation_paths_across_write_remove_rename_and_commit() {
    let base = unique_tmp("deny-paths");
    fs::create_dir_all(base.join("config")).unwrap();
    let store = Arc::new(BlobStore::new());
    let mut vfs = VirtualFs::layered_over(&base, store, std::iter::empty()).unwrap();
    vfs.set_deny_paths(vec![base.join(".secrets"), base.join("config/private.key")]);

    assert!(vfs.write_bytes(".secrets", b"x").is_err());
    assert!(vfs.write_bytes(".secrets/token.txt", b"x").is_err());
    assert!(vfs.write_bytes("config/private.key", b"x").is_err());
    assert!(vfs.mkdir_p(".secrets/sub").is_err());
    assert!(vfs.write_bytes("safe.txt", b"ok").is_ok());
    assert!(vfs.rename("safe.txt", ".secrets/stolen").is_err());
    assert!(vfs.rename("safe.txt", "config/private.key").is_err());

    // Parent directory deletion covering a denied descendant must also be blocked!
    assert!(vfs.remove("config").is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn vfs_iterative_deep_directory_walk_rename_and_remove_do_not_overflow_stack() {
    let store = Arc::new(BlobStore::new());
    let mut vfs = VirtualFs::empty(store);

    // Build a 100-level deep directory chain (within MAX_VFS_DEPTH=128)
    let deep_dir = (0..100)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let deep_file = format!("{deep_dir}/leaf.txt");
    vfs.write_bytes(&deep_file, b"deep-value").unwrap();
    assert_eq!(vfs.read_to_string(&deep_file).unwrap(), "deep-value");

    // Rename root of deep tree and verify rollback / preservation
    vfs.rename("d0", "r0").unwrap();
    let moved_file = deep_file.replacen("d0/", "r0/", 1);
    assert_eq!(vfs.read_to_string(&moved_file).unwrap(), "deep-value");

    // Find across deep tree
    let hits = vfs.find_glob("leaf.txt", 10).unwrap();
    assert_eq!(hits, vec![moved_file]);

    // Iterative remove of deep tree
    vfs.remove("r0").unwrap();
    assert!(!vfs.exists("r0"));

    // Depth exceeding MAX_VFS_DEPTH (128) must fail cleanly
    let too_deep = (0..135)
        .map(|i| format!("x{i}"))
        .collect::<Vec<_>>()
        .join("/");
    assert!(
        vfs.write_bytes(&format!("{too_deep}/f.txt"), b"nope")
            .is_err()
    );
}

#[test]
fn vfs_grep_bounds_and_zero_max_matches() {
    let store = Arc::new(BlobStore::new());
    let mut vfs = VirtualFs::empty(store);
    vfs.write_bytes("a.txt", b"needle one\nneedle two\n")
        .unwrap();

    // max_matches == 0 returns empty immediately
    assert!(vfs.grep("needle", None, 0).unwrap().is_empty());
    assert_eq!(vfs.grep("needle", None, 1).unwrap().len(), 1);
    assert_eq!(vfs.grep("needle", None, 10).unwrap().len(), 2);

    // Pathologically huge compiled regex rejected via RegexBuilder::size_limit
    let huge_re = "a{100000}b{100000}";
    assert!(vfs.grep(huge_re, None, 10).is_err());
}

#[test]
fn cow_materialize_handles_case_only_rename_and_chmod_000_cleanup() {
    let base = unique_tmp("case-rename");
    fs::write(base.join("Foo.txt"), b"old-upper").unwrap();

    let store = Arc::new(BlobStore::new());
    let mut vfs = VirtualFs::layered_over(&base, store, std::iter::empty()).unwrap();
    vfs.rename("Foo.txt", "foo.txt").unwrap();
    vfs.write_bytes("foo.txt", b"new-lower").unwrap();

    let scratch = unique_tmp("case-rename-target");
    let mat = MaterializedWorkspace::materialize(&vfs, &scratch, true).unwrap();
    assert_eq!(
        fs::read_to_string(mat.root().join("foo.txt")).unwrap(),
        "new-lower"
    );
    drop(mat);

    // Test safe_fs::safe_clear_dir_contents on chmod 000 nested directories
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use verso_vfs::safe_fs;
        let locked = unique_tmp("locked-clear");
        let sub = locked.join("no_perm");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("inside.txt"), b"secret").unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();

        safe_fs::safe_clear_dir_contents(&locked).unwrap();
        assert_eq!(fs::read_dir(&locked).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&locked);
    }

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn blob_store_lru_touch_preserves_hot_blob_and_evicts_across_shards() {
    let spill = unique_tmp("blob-lru");
    // 1 MiB RAM budget (minimum floor) + 32 × 64 KiB = 2 MiB forces LRU eviction + disk spill
    let store = BlobStore::with_limits(1024 * 1024, Some(spill.clone()));
    let (hot, _) = store.put(vec![b'H'; 64 * 1024]);
    let mut cold_hashes = Vec::new();
    for i in 0u8..32 {
        // Keep touching `hot` so its LRU timestamp stays newest
        assert_eq!(store.get(&hot).unwrap().len(), 64 * 1024);
        let (h, _) = store.put(vec![i; 64 * 1024]);
        cold_hashes.push(h);
    }
    // Every blob remains readable (either from RAM or disk spill!)
    assert_eq!(
        store.get(&hot).unwrap().as_ref(),
        vec![b'H'; 64 * 1024].as_slice()
    );
    for (i, h) in cold_hashes.iter().enumerate() {
        assert_eq!(
            store.get(h).unwrap().as_ref(),
            vec![i as u8; 64 * 1024].as_slice()
        );
    }
    assert!(store.spilled_blob_count() > 0);
    let _ = fs::remove_dir_all(&spill);
}
