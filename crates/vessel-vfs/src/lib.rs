//! `vessel-vfs`: Persistent HAMT Copy-on-Write Virtual Filesystem, bounded disk-backed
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
    ChangeKind, DirEntry, FileChange, FileType, GrepMatch, OverlayEntry, VfsError, VfsMetadata,
    VfsResult, VfsSnapshot, VirtualFs, normalize_vpath,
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
        assert!(vfs.write_at("small.txt", 10 * 1024 * 1024 * 1024, b"x").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn safe_write_replaces_hardlink_atomically_without_corrupting_linked_target() {
        let base = std::env::temp_dir().join(format!("vessel-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("ws");
        let protected = base.join("protected.txt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&protected, "UNTOUCHED").unwrap();
        std::fs::hard_link(&protected, root.join("alias.txt")).unwrap();

        safe_fs::safe_write_file(&root, "alias.txt", b"NEW_DATA", 0o644).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("alias.txt")).unwrap(), "NEW_DATA");
        assert_eq!(
            std::fs::read_to_string(&protected).unwrap(),
            "UNTOUCHED",
            "atomic temp+renameat must NEVER overwrite a hardlinked target in place!"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn blob_store_spill_and_gc_work() {
        let spill = std::env::temp_dir().join(format!("vessel-cas-gc-{}", std::process::id()));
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
    #[cfg(unix)]
    fn safe_fs_blocks_confused_deputy_symlink_read_and_write() {
        let base = std::env::temp_dir().join(format!("vessel-safefs-{}", std::process::id()));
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

        assert!(root.read_to_string("src/lib.rs").unwrap().contains("\"v1\""));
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
        assert!(root.read_to_string("src/lib.rs").unwrap().contains("\"v1\""));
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

        let mnt_dir = std::env::temp_dir().join(format!(
            "vessel-mux-nfs-test-{}",
            std::process::id()
        ));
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
}
