//! `verso-vfs`: Persistent HAMT Copy-on-Write Virtual Filesystem, bounded disk-backed
//! CAS with GC, descriptor-relative confused-deputy-proof host FS broker, Selective
//! Native CoW Projection, and Multiplexed Pure-Rust Loopback NFSv3 Mount.

pub mod cow;
pub mod nfsv3;
pub mod ptree;
pub mod safe_fs;
pub mod store;
pub mod vfs;

pub use cow::{MaterializedWorkspace, cow_clone_entry, cow_clone_selective};
pub use nfsv3::{LoopbackNfsServer, MultiplexedNfsMount, NfsMount};
pub use ptree::PersistentMap;
pub use store::{BlobHash, BlobStore};
pub use vfs::{
    CHECKPOINT_SCHEMA_VERSION, ChangeKind, CommitReport, DirEntry, FileChange, FileType, GrepMatch,
    OverlayEntry, SkippedCommitEntry, VfsCheckpointEntry, VfsCheckpointManifest,
    VfsCheckpointSnapshot, VfsError, VfsMetadata, VfsResult, VfsSnapshot, VirtualFs,
    normalize_vpath,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    #[cfg(target_os = "macos")]
    use std::sync::RwLock;

    #[test]
    fn persistent_hamt_structural_sharing_and_divergence() {
        let mut base = PersistentMap::new();
        for i in 0..2000 {
            base.insert(format!("file_{i:04}.rs"), i);
        }
        let mut branch_a = base.clone();
        let mut branch_b = base.clone();
        branch_a.insert("file_0042.rs".into(), 9999);
        branch_b.remove("file_0042.rs");

        assert_eq!(base.get("file_0042.rs"), Some(&42));
        assert_eq!(branch_a.get("file_0042.rs"), Some(&9999));
        assert_eq!(branch_b.get("file_0042.rs"), None);
        assert_eq!(base.len(), 2000);
        assert_eq!(branch_b.len(), 1999);
    }

    #[test]
    fn persistent_hamt_collision_node_splits_correctly_on_different_hash() {
        use std::hash::{Hash, Hasher};
        #[derive(Eq, PartialEq, Clone, Debug)]
        struct CollideKey(u8, u8);
        impl Hash for CollideKey {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.1.hash(state);
            }
        }

        let mut m = PersistentMap::new();
        m.insert(CollideKey(1, 0), "a");
        m.insert(CollideKey(2, 0), "b"); // forces Collision node at depth 0
        m.insert(CollideKey(3, 1), "c"); // different hash must split Collision -> Branch!
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(&CollideKey(1, 0)), Some(&"a"));
        assert_eq!(m.get(&CollideKey(2, 0)), Some(&"b"));
        assert_eq!(m.get(&CollideKey(3, 1)), Some(&"c"));
    }

    #[test]
    fn vfs_rejects_huge_truncate_and_sparse_write_oom_dos() {
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        vfs.write_bytes("small.txt", b"hi").unwrap();
        assert!(vfs.truncate("small.txt", 10 * 1024 * 1024 * 1024).is_err());
        assert!(
            vfs.write_at("small.txt", 10 * 1024 * 1024 * 1024, b"x")
                .is_err()
        );
    }

    #[test]
    #[cfg(unix)]
    fn safe_write_replaces_hardlink_atomically_without_corrupting_linked_target() {
        let base = std::env::temp_dir().join(format!("verso-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("ws");
        let protected = base.join("protected.txt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&protected, "UNTOUCHED").unwrap();
        std::fs::hard_link(&protected, root.join("alias.txt")).unwrap();

        safe_fs::safe_write_file(&root, "alias.txt", b"NEW_DATA", 0o644).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("alias.txt")).unwrap(),
            "NEW_DATA"
        );
        assert_eq!(
            std::fs::read_to_string(&protected).unwrap(),
            "UNTOUCHED",
            "atomic temp+renameat must NEVER overwrite a hardlinked target in place!"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn blob_store_spill_and_gc_work() {
        let spill = std::env::temp_dir().join(format!("verso-cas-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill);
        let store = Arc::new(BlobStore::with_limits(1024 * 1024, Some(spill)));
        let (h1, _) = store.put(b"keep-me");
        let (h2, _) = store.put(b"collect-me");
        assert_eq!(store.get(&h1).as_deref(), Some(&b"keep-me"[..]));

        let mut live = HashSet::new();
        live.insert(h1);
        let (reclaimed, _) = store.gc(&live);
        assert_eq!(reclaimed, 1);
        assert!(store.get(&h1).is_some());
        assert!(store.get(&h2).is_none());
    }

    #[test]
    fn deferred_exec_traps_and_symlink_escapes_are_blocked() {
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);

        assert!(matches!(
            vfs.write_bytes(".git/hooks/pre-commit", b"#!/bin/sh\npwn\n"),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert!(matches!(
            vfs.write_bytes(".git/config", b"[core]\nfsmonitor = evil\n"),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert!(matches!(
            vfs.write_bytes(".vscode/tasks.json", b"{}"),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert!(matches!(
            vfs.symlink("leak", "/etc/passwd"),
            Err(VfsError::SymlinkEscape(_))
        ));
        assert!(matches!(
            vfs.symlink("leak2", "../../.ssh/id_rsa"),
            Err(VfsError::SymlinkEscape(_))
        ));
    }

    #[test]
    fn in_root_relative_symlinks_are_allowed_and_escapes_refused() {
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);

        // npm `node_modules/.bin` and venv-style links stay inside the root.
        vfs.symlink("node_modules/.bin/is-number", "../is-number/index.js")
            .unwrap();
        vfs.symlink("venv/lib64", "lib").unwrap();
        vfs.symlink("a/b/up2", "../../c/./d").unwrap();
        vfs.symlink("a/b/root", "../..").unwrap();
        assert_eq!(
            vfs.readlink("node_modules/.bin/is-number").unwrap(),
            "../is-number/index.js"
        );

        // Escapes: too many `..`, `..` after a normal component (which can climb
        // out through another in-root link), and absolute targets without a grant.
        for (link, target) in [
            ("a/up3", "../../c"),
            ("top", ".."),
            ("deep/d1/d2/y", "x/.."),
            ("a/b/z", "../c/../../.."),
            ("leak", "/etc/passwd"),
            ("leak2", "../../.ssh/id_rsa"),
            ("empty", ""),
            ("a/b/win", "..\\..\\..\\x"),
        ] {
            assert!(
                matches!(vfs.symlink(link, target), Err(VfsError::SymlinkEscape(_))),
                "{link} -> {target} must be refused"
            );
        }

        // Absolute targets are allowed only inside read-only granted roots
        // (Unix-style paths are not absolute on Windows, so this part is Unix-only).
        #[cfg(unix)]
        absolute_targets_need_a_granted_root(&mut vfs);
    }

    #[cfg(unix)]
    fn absolute_targets_need_a_granted_root(vfs: &mut VirtualFs) {
        vfs.set_absolute_symlink_roots(vec![std::path::PathBuf::from("/opt/homebrew")]);
        vfs.symlink("venv/bin/python3", "/opt/homebrew/bin/python3")
            .unwrap();
        for target in [
            "/opt/homebrew/../../etc/passwd",
            "/opt/homebrewx/bin/python3",
            "/opt",
            "/etc/passwd",
        ] {
            assert!(
                matches!(
                    vfs.symlink("venv/bin/bad", target),
                    Err(VfsError::SymlinkEscape(_))
                ),
                "absolute target {target} must be refused"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn commit_writes_in_root_symlinks_and_reports_skipped_ones() {
        let base = std::env::temp_dir().join(format!("verso-commit-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::layered_over(&base, store, Vec::<String>::new()).unwrap();
        vfs.set_absolute_symlink_roots(vec![std::path::PathBuf::from("/usr")]);

        vfs.write_bytes("node_modules/is-number/index.js", b"module.exports = 1;\n")
            .unwrap();
        vfs.symlink("node_modules/.bin/is-number", "../is-number/index.js")
            .unwrap();
        vfs.symlink("venv/bin/python3", "/usr/bin/python3").unwrap();
        vfs.write_bytes("after.txt", b"written after the links")
            .unwrap();

        let report = vfs.commit_to_host_report(&base).unwrap();
        assert_eq!(
            std::fs::read_link(base.join("node_modules/.bin/is-number")).unwrap(),
            std::path::PathBuf::from("../is-number/index.js")
        );
        assert_eq!(
            std::fs::read_to_string(base.join("node_modules/.bin/is-number")).unwrap(),
            "module.exports = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(base.join("after.txt")).unwrap(),
            "written after the links"
        );
        // Absolute links never reach the host; they are reported, not fatal.
        assert!(std::fs::symlink_metadata(base.join("venv/bin/python3")).is_err());
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].path, "venv/bin/python3");
        assert_eq!(report.skipped[0].target, "/usr/bin/python3");
        assert!(!report.skipped[0].reason.is_empty());
        assert!(report.applied >= 3);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn safe_symlink_rechecks_target_against_link_location() {
        let base = std::env::temp_dir().join(format!("verso-safe-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        safe_fs::safe_symlink(&base, "a/b/ok", "../../top.txt").unwrap();
        assert_eq!(
            std::fs::read_link(base.join("a/b/ok")).unwrap(),
            std::path::PathBuf::from("../../top.txt")
        );
        for (link, target) in [
            ("a/esc", "../../x"),
            ("a/mid", "b/../../.."),
            ("abs", "/etc/passwd"),
        ] {
            assert!(
                matches!(
                    safe_fs::safe_symlink(&base, link, target),
                    Err(VfsError::SymlinkEscape(_))
                ),
                "{link} -> {target} must be refused on the host"
            );
            assert!(std::fs::symlink_metadata(base.join(link)).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checkpoint_round_trips_in_root_symlinks() {
        let dir = std::env::temp_dir().join(format!("verso-ckpt-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(Arc::clone(&store));
        vfs.symlink("node_modules/.bin/x", "../x/cli.js").unwrap();
        vfs.save_checkpoint_to_dir(&dir).unwrap();
        let loaded = VirtualFs::load_checkpoint_from_dir(
            &dir,
            store,
            Vec::<String>::new(),
            Vec::new(),
            false,
            true,
            None,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            loaded.readlink("node_modules/.bin/x").unwrap(),
            "../x/cli.js"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("verso-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Canonical so macOS `/var` -> `/private/var` does not matter.
        std::fs::canonicalize(&d).unwrap()
    }

    #[test]
    #[cfg(unix)]
    fn commit_skips_links_that_resolve_out_through_existing_host_links() {
        let base = fresh_dir("commit-outward");
        let ws = base.join("ws");
        let outside = base.join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "S").unwrap();
        // The host workspace already holds links that point out of it.
        std::os::unix::fs::symlink(&outside, ws.join("vendor")).unwrap();
        std::os::unix::fs::symlink("..", ws.join("up")).unwrap();

        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        vfs.symlink("use-vendor", "vendor/secret").unwrap();
        vfs.symlink("use-up", "up/outside/secret").unwrap();
        vfs.symlink("ok", "real.txt").unwrap();
        vfs.write_bytes("real.txt", b"r").unwrap();

        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert!(std::fs::symlink_metadata(ws.join("use-vendor")).is_err());
        assert!(std::fs::symlink_metadata(ws.join("use-up")).is_err());
        assert_eq!(std::fs::read_to_string(ws.join("ok")).unwrap(), "r");
        let mut skipped: Vec<_> = report.skipped.iter().map(|s| s.path.as_str()).collect();
        skipped.sort();
        assert_eq!(skipped, vec!["use-up", "use-vendor"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn links_at_or_into_protected_paths_are_never_published() {
        let ws = fresh_dir("commit-protected");
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        // In the sandbox, a link at an ancestor of a protected file is refused outright.
        assert!(matches!(
            vfs.symlink(".vscode", "cfg"),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert!(matches!(
            vfs.symlink("sub/.vscode", "../cfg"),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        // A link whose target lands on a protected path is not published.
        vfs.symlink("hook", ".git/hooks/pre-commit").unwrap();
        vfs.write_bytes("cfg/tasks.json", b"{}").unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert!(std::fs::symlink_metadata(ws.join("hook")).is_err());
        assert!(std::fs::symlink_metadata(ws.join(".vscode")).is_err());
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].path, "hook");

        // Same for a checkpointed or reverse-synced link: the commit re-checks the link path.
        let mut raw = VirtualFs::empty(Arc::new(BlobStore::new()));
        raw.set_security_flags(true, false); // no VFS-side check, host must still refuse
        raw.symlink(".vscode", "cfg").unwrap();
        raw.set_security_flags(false, true);
        let r2 = raw.commit_to_host_report(&ws).unwrap();
        assert!(std::fs::symlink_metadata(ws.join(".vscode")).is_err());
        assert_eq!(r2.skipped.len(), 1);
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn commit_into_a_protected_directory_is_refused() {
        let repo = fresh_dir("commit-root");
        std::fs::create_dir_all(repo.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(".git", repo.join("alias")).unwrap();
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        vfs.write_bytes("pre-commit", b"#!/bin/sh\necho pwn\n")
            .unwrap();

        for target in [repo.join(".git/hooks"), repo.join("alias/hooks")] {
            assert!(
                matches!(
                    vfs.commit_to_host_report(&target),
                    Err(VfsError::DeferredExecBlocked(_))
                ),
                "commit into {} must be refused",
                target.display()
            );
        }
        assert!(!repo.join(".git/hooks/pre-commit").exists());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    #[cfg(unix)]
    fn a_skipped_link_never_deletes_the_existing_host_file() {
        let ws = fresh_dir("commit-nondestructive");
        std::fs::write(ws.join("keep.txt"), "original").unwrap();
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        // Longer than the host's symlink target limit, so `symlinkat` fails.
        let long = vec!["a".repeat(200); 30].join("/");
        vfs.symlink("keep.txt", long).unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(
            std::fs::read_to_string(ws.join("keep.txt")).unwrap(),
            "original"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn commit_refuses_unicode_equivalent_spelling_of_a_denied_file() {
        let ws = fresh_dir("commit-nfd");
        let nfc = "caf\u{e9}.key";
        let nfd = "cafe\u{301}.key";
        std::fs::write(ws.join(nfc), "DENIED").unwrap();
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        vfs.set_deny_paths(vec![ws.join(nfc)]);
        vfs.write_bytes(nfd, b"overwrite").unwrap();
        assert!(matches!(
            vfs.commit_to_host_report(&ws),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        let mut link_vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        link_vfs.set_deny_paths(vec![ws.join(nfc)]);
        link_vfs.symlink(nfd, "x").unwrap();
        assert!(matches!(
            link_vfs.commit_to_host_report(&ws),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert_eq!(std::fs::read_to_string(ws.join(nfc)).unwrap(), "DENIED");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn checkpoint_rejects_entries_under_a_symlink_parent() {
        let dir = fresh_dir("ckpt-parent");
        let manifest = VfsCheckpointManifest {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            base_host_dir: None,
            entries: vec![
                (
                    "a".into(),
                    VfsCheckpointEntry::Symlink {
                        target: "x".into(),
                        mtime_secs: 0,
                    },
                ),
                (
                    "a/b".into(),
                    VfsCheckpointEntry::Symlink {
                        target: "y".into(),
                        mtime_secs: 0,
                    },
                ),
            ],
            snapshots: Vec::new(),
        };
        std::fs::write(dir.join("vfs.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        let res = VirtualFs::load_checkpoint_from_dir(
            &dir,
            Arc::new(BlobStore::new()),
            Vec::<String>::new(),
            Vec::new(),
            false,
            true,
            None,
            Vec::new(),
        );
        assert!(
            matches!(res, Err(VfsError::InvalidPath(_))),
            "{:?}",
            res.err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn checkpoint_quarantines_links_that_lost_their_grant() {
        let dir = fresh_dir("ckpt-quarantine");
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(Arc::clone(&store));
        vfs.set_absolute_symlink_roots(vec![std::path::PathBuf::from("/usr")]);
        vfs.symlink("venv/bin/python3", "/usr/bin/python3").unwrap();
        vfs.write_bytes("keep.txt", b"k").unwrap();
        vfs.snapshot("s1");
        vfs.save_checkpoint_to_dir(&dir).unwrap();
        // Resume strips grants: the link is quarantined, the rest still loads.
        let loaded = VirtualFs::load_checkpoint_from_dir(
            &dir,
            store,
            Vec::<String>::new(),
            Vec::new(),
            false,
            true,
            None,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(loaded.read_to_string("keep.txt").unwrap(), "k");
        assert!(loaded.readlink("venv/bin/python3").is_err());
        let q = loaded.quarantined_symlinks();
        assert_eq!(q.len(), 2, "{q:?}");
        assert!(q.iter().all(|e| e.path == "venv/bin/python3"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn load_with_no_grants(
        dir: &std::path::Path,
        base: Option<std::path::PathBuf>,
    ) -> VfsResult<VirtualFs> {
        VirtualFs::load_checkpoint_from_dir(
            dir,
            Arc::new(BlobStore::new()),
            Vec::<String>::new(),
            Vec::new(),
            false,
            true,
            base,
            Vec::new(),
        )
    }

    fn write_manifest(dir: &std::path::Path, entries: Vec<(String, VfsCheckpointEntry)>) {
        let manifest = VfsCheckpointManifest {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            base_host_dir: None,
            entries,
            snapshots: Vec::new(),
        };
        std::fs::write(dir.join("vfs.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
    }

    fn link_entry(target: &str) -> VfsCheckpointEntry {
        VfsCheckpointEntry::Symlink {
            target: target.into(),
            mtime_secs: 0,
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_quarantined_link_never_deletes_the_host_destination() {
        let base = fresh_dir("quarantine-commit");
        let (ckpt, ws) = (base.join("ckpt"), base.join("ws"));
        std::fs::create_dir_all(ws.join("tools")).unwrap();
        std::fs::write(ws.join("tools/keep.txt"), "keep").unwrap();
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.set_absolute_symlink_roots(vec![std::path::PathBuf::from("/usr")]);
        vfs.symlink("tools", "/usr/bin").unwrap();
        vfs.save_checkpoint_to_dir(&ckpt).unwrap();

        let loaded = load_with_no_grants(&ckpt, None).unwrap();
        assert_eq!(loaded.quarantined_symlinks().len(), 1);
        let report = loaded.commit_to_host_report(&ws).unwrap();
        assert_eq!(report.applied, 0, "{report:?}");
        assert_eq!(
            std::fs::read_to_string(ws.join("tools/keep.txt")).unwrap(),
            "keep"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn commit_skips_links_through_or_onto_any_existing_symlink() {
        let ws = fresh_dir("commit-no-chains");
        std::fs::create_dir_all(ws.join("real")).unwrap();
        std::fs::write(ws.join("real/f"), "f").unwrap();
        std::os::unix::fs::symlink("real", ws.join("alias")).unwrap();
        std::os::unix::fs::symlink("real/f", ws.join("leaf-link")).unwrap();
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.symlink("via-alias", "alias/f").unwrap();
        vfs.symlink("onto-link", "leaf-link").unwrap();
        vfs.symlink("direct", "real/f").unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        let mut skipped: Vec<_> = report.skipped.iter().map(|s| s.path.as_str()).collect();
        skipped.sort();
        assert_eq!(skipped, vec!["onto-link", "via-alias"]);
        assert_eq!(std::fs::read_to_string(ws.join("direct")).unwrap(), "f");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn a_later_link_cannot_redirect_an_earlier_one() {
        let ws = fresh_dir("commit-later-link");
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.write_bytes("sub/x", b"x").unwrap();
        // `a` sorts before `b`; `b` would turn `a`'s missing middle component into a link.
        vfs.symlink("a", "b/x").unwrap();
        vfs.symlink("b", "sub").unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert!(std::fs::symlink_metadata(ws.join("a")).is_err());
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].path, "a");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn commit_skips_a_link_when_its_path_cannot_be_inspected() {
        use std::os::unix::fs::PermissionsExt;
        let ws = fresh_dir("commit-locked");
        std::fs::create_dir_all(ws.join("locked")).unwrap();
        std::fs::set_permissions(ws.join("locked"), std::fs::Permissions::from_mode(0o400))
            .unwrap();
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.symlink("l", "locked/f").unwrap();
        let report = vfs.commit_to_host_report(&ws);
        std::fs::set_permissions(ws.join("locked"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let report = report.unwrap();
        assert!(std::fs::symlink_metadata(ws.join("l")).is_err());
        assert_eq!(report.skipped.len(), 1);
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn commit_caps_symlink_target_size_and_depth() {
        let ws = fresh_dir("commit-caps");
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.symlink("deep", vec!["d"; 70].join("/")).unwrap();
        vfs.symlink("long", "x".repeat(1100)).unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
        assert!(report.skipped.iter().all(|s| s.reason.contains("limit")));
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn safe_readlink_rejects_non_utf8_targets() {
        use std::os::unix::ffi::OsStrExt;
        let ws = fresh_dir("readlink-bytes");
        let target = std::ffi::OsStr::from_bytes(b"caf\xff");
        if std::os::unix::fs::symlink(target, ws.join("l")).is_ok() {
            assert!(matches!(
                safe_fs::safe_readlink(&ws, "l"),
                Err(VfsError::InvalidPath(_))
            ));
        }
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    #[cfg(unix)]
    fn commit_checks_the_supplied_target_dir_spelling_too() {
        let repo = fresh_dir("commit-gitlink");
        std::fs::create_dir_all(repo.join("gitdir/hooks")).unwrap();
        std::os::unix::fs::symlink("gitdir", repo.join(".git")).unwrap();
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.write_bytes("pre-commit", b"#!/bin/sh\n").unwrap();
        assert!(matches!(
            vfs.commit_to_host_report(&repo.join(".git/hooks")),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert!(!repo.join("gitdir/hooks/pre-commit").exists());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn commit_refuses_a_unicode_equivalent_ancestor_of_a_denied_file() {
        let base = fresh_dir("commit-nfd-dir");
        let (ckpt, ws) = (base.join("ckpt"), base.join("ws"));
        std::fs::create_dir_all(&ckpt).unwrap();
        std::fs::create_dir_all(ws.join("d\u{e9}")).unwrap();
        std::fs::write(ws.join("d\u{e9}/secret"), "DENIED").unwrap();
        write_manifest(
            &ckpt,
            vec![("de\u{301}".into(), VfsCheckpointEntry::Whiteout)],
        );
        let mut vfs = load_with_no_grants(&ckpt, None).unwrap();
        vfs.set_deny_paths(vec![ws.join("d\u{e9}/secret")]);
        assert!(matches!(
            vfs.commit_to_host_report(&ws),
            Err(VfsError::DeferredExecBlocked(_))
        ));
        assert_eq!(
            std::fs::read_to_string(ws.join("d\u{e9}/secret")).unwrap(),
            "DENIED"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn a_denied_sibling_does_not_block_an_unrelated_link() {
        let ws = fresh_dir("commit-sibling");
        std::fs::create_dir_all(ws.join("d")).unwrap();
        std::fs::write(ws.join("d/ok.txt"), "ok").unwrap();
        std::fs::write(ws.join("d/secret"), "s").unwrap();
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.set_deny_paths(vec![ws.join("d/secret")]);
        vfs.symlink("l", "d/ok.txt").unwrap();
        let report = vfs.commit_to_host_report(&ws).unwrap();
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert_eq!(std::fs::read_to_string(ws.join("l")).unwrap(), "ok");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn colon_names_are_relative_unless_drive_prefixed() {
        assert!(safe_fs::relative_symlink_stays_inside(
            "a/l",
            "build:debug/x"
        ));
        assert!(safe_fs::relative_symlink_stays_inside("a/l", "../ab:c"));
    }

    #[test]
    fn checkpoint_limits_entry_depth_and_checks_base_parents() {
        let base = fresh_dir("ckpt-limits");
        let (ckpt, ws) = (base.join("ckpt"), base.join("ws"));
        std::fs::create_dir_all(&ckpt).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        write_manifest(&ckpt, vec![(vec!["d"; 200].join("/"), link_entry("x"))]);
        assert!(matches!(
            load_with_no_grants(&ckpt, None),
            Err(VfsError::InvalidPath(_))
        ));
        // A stored entry under a base-layer file is something `symlink()` would refuse.
        std::fs::write(ws.join("f"), "file").unwrap();
        write_manifest(&ckpt, vec![("f/x".into(), link_entry("y"))]);
        assert!(matches!(
            load_with_no_grants(&ckpt, Some(ws.clone())),
            Err(VfsError::InvalidPath(_))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_drive_prefixed_targets_are_not_relative() {
        for t in ["C:/tools/x", "c:x", "C:"] {
            assert!(
                !safe_fs::relative_symlink_stays_inside("a/b/l", t),
                "{t} must be refused"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn an_exact_read_only_file_grant_is_a_valid_absolute_target() {
        let mut vfs = VirtualFs::empty(Arc::new(BlobStore::new()));
        vfs.set_absolute_symlink_roots(vec![std::path::PathBuf::from("/usr/bin/python3")]);
        vfs.symlink("py", "/usr/bin/python3").unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn safe_fs_blocks_confused_deputy_symlink_read_and_write() {
        let base = std::env::temp_dir().join(format!("verso-safefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("ws");
        let outside = base.join("secret.txt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&outside, "TOP_SECRET").unwrap();

        // Plant a symlink inside workspace pointing outside
        std::os::unix::fs::symlink(&outside, root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&base, root.join("dirlink")).unwrap();

        assert!(matches!(
            safe_fs::safe_read_file(&root, "link.txt"),
            Err(VfsError::SymlinkEscape(_))
        ));
        assert!(matches!(
            safe_fs::safe_write_file(&root, "link.txt", b"overwrite", 0o644),
            Err(VfsError::SymlinkEscape(_))
        ));
        assert!(matches!(
            safe_fs::safe_write_file(&root, "dirlink/pwn.txt", b"escape", 0o644),
            Err(VfsError::SymlinkEscape(_))
        ));
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "TOP_SECRET");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cow_fork_snapshot_rollback_and_dedup() {
        let store = Arc::new(BlobStore::new());
        let mut root = VirtualFs::empty(Arc::clone(&store));
        root.write_bytes("src/lib.rs", b"pub fn hello() -> &'static str { \"v1\" }\n")
            .unwrap();
        let _snap = root.snapshot("v1");

        let mut forks: Vec<VirtualFs> = (0..100).map(|_| root.fork()).collect();
        forks[0]
            .edit_file("src/lib.rs", "\"v1\"", "\"branch-0\"")
            .unwrap();
        forks[1]
            .write_bytes("extra.txt", b"only in branch 1")
            .unwrap();

        assert!(
            root.read_to_string("src/lib.rs")
                .unwrap()
                .contains("\"v1\"")
        );
        assert!(
            forks[0]
                .read_to_string("src/lib.rs")
                .unwrap()
                .contains("\"branch-0\"")
        );
        assert!(!forks[0].exists("extra.txt"));
        assert!(forks[1].exists("extra.txt"));

        root.write_bytes("src/lib.rs", b"broken").unwrap();
        root.restore("v1").unwrap();
        assert!(
            root.read_to_string("src/lib.rs")
                .unwrap()
                .contains("\"v1\"")
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_multiplexed_nfsv3_mount_isolates_slots_and_hides_siblings() {
        let store = Arc::new(BlobStore::new());
        let mut vfs_a = VirtualFs::empty(Arc::clone(&store));
        vfs_a.write_bytes("who.txt", b"slot-A\n").unwrap();
        let mut vfs_b = VirtualFs::empty(Arc::clone(&store));
        vfs_b.write_bytes("who.txt", b"slot-B\n").unwrap();

        let shared_a = Arc::new(RwLock::new(vfs_a));
        let shared_b = Arc::new(RwLock::new(vfs_b));

        let mnt_dir =
            std::env::temp_dir().join(format!("verso-mux-nfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mnt_dir);

        let mux = MultiplexedNfsMount::start(&mnt_dir, true)
            .expect("multiplexed NFSv3 mount should succeed");

        let path_a = mux.bind_slot("slot-a", Arc::clone(&shared_a));
        let path_b = mux.bind_slot("slot-b", Arc::clone(&shared_b));

        // Security: listing root mount point must NOT reveal sibling slot names!
        let root_entries: Vec<String> = std::fs::read_dir(mux.mount_point())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            root_entries.is_empty(),
            "root readdir leaked slots: {root_entries:?}"
        );

        // Both slots read & write independently in O(1) with zero extra mounts!
        assert_eq!(
            std::fs::read_to_string(path_a.join("who.txt")).unwrap(),
            "slot-A\n"
        );
        assert_eq!(
            std::fs::read_to_string(path_b.join("who.txt")).unwrap(),
            "slot-B\n"
        );
        std::fs::write(path_a.join("from_posix.txt"), "hello-a").unwrap();
        assert_eq!(
            shared_a
                .read()
                .unwrap()
                .read_to_string("from_posix.txt")
                .unwrap(),
            "hello-a"
        );
        assert!(!shared_b.read().unwrap().exists("from_posix.txt"));

        // Unbinding slot-a immediately invalidates access
        mux.unbind_slot("slot-a");
        assert!(std::fs::read_to_string(path_a.join("who.txt")).is_err());

        drop(mux);
    }

    #[test]
    fn opaque_dir_recursive_delete_and_file_dir_replacements_commit_cleanly() {
        let base = std::env::temp_dir().join(format!("verso-vfs-r1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("del_dir/sub")).unwrap();
        std::fs::write(base.join("del_dir/top.txt"), "top").unwrap();
        std::fs::write(base.join("del_dir/sub/deep.txt"), "deep").unwrap();
        std::fs::create_dir_all(base.join("opaque_dir")).unwrap();
        std::fs::write(base.join("opaque_dir/old.txt"), "old").unwrap();
        std::fs::create_dir_all(base.join("d2f/sub")).unwrap();
        std::fs::write(base.join("d2f/sub/x.txt"), "x").unwrap();
        std::fs::write(base.join("f2d"), "was-file").unwrap();

        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::layered_over(&base, store, Vec::<String>::new()).unwrap();

        // 1. Delete non-empty dir
        vfs.remove("del_dir").unwrap();
        assert!(!vfs.exists("del_dir"));
        assert!(!vfs.exists("del_dir/top.txt"));

        // 2. Opaque dir (`rm -rf opaque_dir && mkdir opaque_dir`) must NOT resurrect old.txt!
        vfs.remove("opaque_dir").unwrap();
        vfs.mkdir_p("opaque_dir").unwrap();
        assert!(!vfs.exists("opaque_dir/old.txt"));
        assert!(vfs.list_dir("opaque_dir").unwrap().is_empty());
        vfs.write_bytes("opaque_dir/new.txt", b"new").unwrap();

        // 3. Dir -> File replacement must mask ghost descendants!
        vfs.remove("d2f").unwrap();
        vfs.write_bytes("d2f", b"now-file").unwrap();
        assert_eq!(vfs.read_to_string("d2f").unwrap(), "now-file");
        assert!(vfs.read_to_string("d2f/sub/x.txt").is_err());

        // 4. File -> Dir replacement
        vfs.remove("f2d").unwrap();
        vfs.mkdir_p("f2d").unwrap();
        vfs.write_bytes("f2d/child.txt", b"child").unwrap();

        // Commit all 4 transformations onto host `base` and verify exact state!
        vfs.commit_to_host(&base).unwrap();
        assert!(
            !base.join("del_dir").exists(),
            "non-empty dir must be deleted on commit"
        );
        assert!(
            !base.join("opaque_dir/old.txt").exists(),
            "old file must not survive opaque dir commit"
        );
        assert_eq!(
            std::fs::read_to_string(base.join("opaque_dir/new.txt")).unwrap(),
            "new"
        );
        assert!(base.join("d2f").is_file());
        assert_eq!(
            std::fs::read_to_string(base.join("d2f")).unwrap(),
            "now-file"
        );
        assert!(base.join("f2d").is_dir());
        assert_eq!(
            std::fs::read_to_string(base.join("f2d/child.txt")).unwrap(),
            "child"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn vfs_hardening_case_rename_self_rename_deny_paths_and_spill_integrity() {
        // 1. BlobHash::from_hex must NEVER panic on 64-byte multibyte UTF-8!
        let multibyte_64 = "é".repeat(32);
        assert_eq!(multibyte_64.len(), 64);
        assert!(BlobHash::from_hex(&multibyte_64).is_none());

        // 2. BlobStore spill reload verifies SHA-256 integrity and rejects corrupted disk blobs!
        let spill_dir =
            std::env::temp_dir().join(format!("verso-spill-chk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill_dir);
        {
            let store = BlobStore::with_limits(1024 * 1024, Some(spill_dir.clone()));
            let (h1, _) = store.put(vec![b'A'; 600 * 1024]);
            let (_h2, _) = store.put(vec![b'B'; 600 * 1024]);
            let hex = h1.to_hex();
            let p = spill_dir.join(&hex[..2]).join(&hex[2..]);
            if p.exists() {
                std::fs::write(&p, b"tampered-bytes").unwrap();
                assert!(
                    store.get(&h1).is_none(),
                    "corrupted spill blob must be rejected"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&spill_dir);

        // 3. rename("a","a/b"), non-empty dir overwrite, mode preservation, trailing spaces,
        //    base deny_paths, intermediate symlink isolation, and case-only APFS rename!
        let base = std::env::temp_dir().join(format!("verso-vfs-r2-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("verso-vfs-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(base.join("secret_dir")).unwrap();
        std::fs::write(base.join("secret_dir/key.txt"), "top-secret").unwrap();
        std::fs::write(base.join("readme.md"), "case-rename-content").unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("leak.txt"), "outside-data").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, base.join("escape_link")).unwrap();

        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::layered_over(&base, store, Vec::<String>::new()).unwrap();
        vfs.set_deny_paths(vec![base.join("secret_dir")]);

        // Base deny_paths hides secret_dir completely
        assert!(vfs.read_bytes("secret_dir/key.txt").is_err());
        assert!(
            !vfs.list_dir_names("")
                .unwrap()
                .contains(&"secret_dir".to_string())
        );
        // Intermediate base symlink cannot disclose outside directory entries!
        #[cfg(unix)]
        assert!(vfs.list_dir_names("escape_link").is_err());

        // Self-nesting rename("a", "a/b") fails cleanly instead of overflowing stack
        vfs.mkdir_p("a").unwrap();
        assert!(matches!(
            vfs.rename("a", "a/b"),
            Err(VfsError::InvalidPath(_))
        ));

        // Renaming dir over non-empty dir returns NotEmpty
        vfs.write_bytes("a/x.txt", b"x").unwrap();
        vfs.mkdir_p("b").unwrap();
        vfs.write_bytes("b/y.txt", b"y").unwrap();
        assert!(matches!(vfs.rename("a", "b"), Err(VfsError::NotEmpty(_))));

        // Preserve executable mode on write_bytes + preserve trailing space in filename
        vfs.write_bytes_with_mode("run.sh", b"#!/bin/sh\n", 0o755)
            .unwrap();
        vfs.write_bytes("run.sh", b"#!/bin/sh\necho hi\n").unwrap();
        assert_eq!(vfs.metadata("run.sh").unwrap().mode, 0o755);
        vfs.write_bytes("notes.txt ", b"trailing-space").unwrap();
        assert_eq!(vfs.read_to_string("notes.txt ").unwrap(), "trailing-space");
        assert!(!vfs.exists("notes.txt"));

        // Case-only file & directory renames (`readme.md` -> `README.md`, `mydir` -> `MYDIR`)
        // commit cleanly even on case-insensitive APFS!
        std::fs::create_dir_all(base.join("mydir")).unwrap();
        std::fs::write(base.join("mydir/a.txt"), "dir-content").unwrap();
        assert!(
            !vfs.exists("MYDIR"),
            "case-sensitive VFS must not report MYDIR before rename"
        );
        vfs.rename("mydir", "MYDIR").unwrap();
        vfs.rename("readme.md", "README.md").unwrap();
        vfs.commit_to_host(&base).unwrap();
        assert_eq!(
            std::fs::read_to_string(base.join("README.md")).unwrap(),
            "case-rename-content"
        );
        assert_eq!(
            std::fs::read_to_string(base.join("MYDIR/a.txt")).unwrap(),
            "dir-content"
        );
        assert!(
            !base.join("MYDIR/mydir").exists(),
            "must not nest mydir inside MYDIR"
        );

        // safe_remove_tree_nofollow unlinks a symlink WITHOUT deleting its host target!
        #[cfg(unix)]
        {
            let link_tmp = base.join("fake_tmp");
            std::os::unix::fs::symlink(&outside, &link_tmp).unwrap();
            safe_fs::safe_remove_tree_nofollow(&link_tmp).unwrap();
            assert!(!link_tmp.exists());
            assert!(
                outside.join("leak.txt").exists(),
                "host target must survive symlink removal!"
            );
            assert!(matches!(
                safe_fs::open_root_dir(&base.join("escape_link")),
                Err(VfsError::SymlinkEscape(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
