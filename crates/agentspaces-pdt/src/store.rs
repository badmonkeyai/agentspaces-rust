// Copyright 2026 Bad Monkey, Inc.
// Author: Al Baker
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! A durable node store: one file per node under a directory, so a member keeps what it shared
//! and fetched across restarts.
//!
//! A node lives at `<dir>/nodes/<last two characters of its CID>/<CID>`. A write goes through a
//! temporary file and a rename, so a crash never leaves half a node under its name; a read
//! verifies the bytes against the CID and removes a file that fails, which then reads as
//! missing and is fetched again. The set of CIDs held is kept in memory after one scan, so
//! `has` never touches the disk.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentspaces::wire::pdt::cid;
use agentspaces::wire::pdt::store::Nodes;

/// Nodes in files under a directory.
#[derive(Debug)]
pub struct FileNodes {
    dir: PathBuf,
    held: Mutex<HashSet<String>>,
    bytes: Mutex<u64>,
}

impl FileNodes {
    /// The store under `dir`, created when missing; scans what it already holds.
    pub fn open(dir: &Path) -> std::io::Result<FileNodes> {
        let nodes = dir.join("nodes");
        std::fs::create_dir_all(&nodes)?;
        let mut held = HashSet::new();
        let mut bytes = 0u64;
        for fan in std::fs::read_dir(&nodes)? {
            let fan = fan?.path();
            if !fan.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&fan)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if cid::is_cid(&name) {
                    bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
                    held.insert(name);
                } else if name.ends_with(".part") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(FileNodes { dir: dir.to_path_buf(), held: Mutex::new(held), bytes: Mutex::new(bytes) })
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The nodes held.
    pub fn len(&self) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether the store holds no node.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes held.
    pub fn total_bytes(&self) -> u64 {
        *self.bytes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path_of(&self, c: &str) -> PathBuf {
        let fan = &c[c.len().saturating_sub(2)..];
        self.dir.join("nodes").join(fan).join(c)
    }

    fn forget(&self, c: &str) {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).remove(c);
    }

    /// Every node held, by CID.
    pub fn cids(&self) -> Vec<String> {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    /// Deletes one node; answers whether it was held.
    pub fn remove(&self, c: &str) -> bool {
        if !self.has(c) {
            return false;
        }
        let path = self.path_of(c);
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&path);
        self.forget(c);
        let mut bytes = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        *bytes = bytes.saturating_sub(len);
        true
    }

    /// Node collection (annex H, retention): keeps every node reachable over links from `keep` (tree roots, blob
    /// roots, `vg` nodes, whose parent chain is kept but not the versions they name) and deletes the rest. A root that is not held is skipped; a node that fails to decode is
    /// kept, never followed. Answers the nodes and bytes deleted.
    pub fn collect(&self, keep: &[String]) -> Collected {
        let mut marked: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = keep.iter().filter(|c| self.has(c)).cloned().collect();
        while let Some(c) = stack.pop() {
            if !marked.insert(c.clone()) {
                continue;
            }
            let Some(data) = self.get(&c) else { continue };
            // A version-graph node names its version's root and bases as CIDs; following them would keep every
            // version it describes. Only its parent chain (`p`) is kept, so history can still be walked.
            if let Ok(node) = agentspaces::wire::pdt::node::decode(&data, Some(&c))
                && node.kind == agentspaces::wire::pdt::node::KIND_VG
            {
                stack.extend(node.links("p").iter().filter(|l| self.has(l) && !marked.contains(*l)).cloned());
                continue;
            }
            if let Ok(links) = agentspaces::wire::pdt::node::links(&data, Some(&c)) {
                stack.extend(links.into_iter().filter(|l| self.has(l) && !marked.contains(l)));
            }
        }
        let before = self.total_bytes();
        let mut nodes = 0;
        for c in self.cids() {
            if !marked.contains(&c) && self.remove(&c) {
                nodes += 1;
            }
        }
        Collected { nodes, bytes: before.saturating_sub(self.total_bytes()), kept: marked.len() }
    }
}

/// What a node collection did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Collected {
    /// Nodes deleted.
    pub nodes: usize,
    /// Bytes freed.
    pub bytes: u64,
    /// Nodes kept.
    pub kept: usize,
}

impl Nodes for FileNodes {
    fn get(&self, c: &str) -> Option<Arc<[u8]>> {
        if !cid::is_cid(c) || !self.has(c) {
            return None;
        }
        let path = self.path_of(c);
        let bytes = std::fs::read(&path).ok();
        match bytes {
            Some(b) if cid::verifies(c, &b) => Some(Arc::from(b)),
            _ => {
                // missing or corrupt on disk: forgotten, so the next read fetches it again
                let _ = std::fs::remove_file(&path);
                self.forget(c);
                None
            }
        }
    }

    fn has(&self, c: &str) -> bool {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).contains(c)
    }

    fn put(&self, c: &str, data: &[u8]) -> bool {
        if !cid::is_cid(c) || self.has(c) {
            return false;
        }
        let path = self.path_of(c);
        let Some(parent) = path.parent() else { return false };
        if std::fs::create_dir_all(parent).is_err() {
            return false;
        }
        let temp = parent.join(format!("{c}.{}.part", std::process::id()));
        let written = std::fs::File::create(&temp)
            .and_then(|mut f| f.write_all(data).and_then(|()| f.sync_data()))
            .and_then(|()| std::fs::rename(&temp, &path));
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
            return false;
        }
        self.held.lock().unwrap_or_else(|e| e.into_inner()).insert(c.to_string());
        *self.bytes.lock().unwrap_or_else(|e| e.into_inner()) += data.len() as u64;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentspaces::wire::pdt::blob;
    use agentspaces::wire::pdt::store::Flusher;

    #[test]
    fn nodes_survive_a_reopen_and_corruption_reads_as_missing() {
        let dir = std::env::temp_dir().join(format!("filenodes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data: Vec<u8> = (0..700_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 7) as u8).collect();
        let root = {
            let store = FileNodes::open(&dir).unwrap();
            let written = blob::write_bytes(&data, &mut Flusher::new(&store)).unwrap();
            assert!(store.len() > 1);
            written.root
        };
        let store = FileNodes::open(&dir).unwrap();
        assert_eq!(blob::read_all(&store, &root).unwrap(), data);
        // corrupt one chunk on disk: it reads as missing, never as wrong bytes
        let chunk = blob::chunks(&store, &root).unwrap()[0].cid.clone();
        std::fs::write(store.path_of(&chunk), b"not the chunk").unwrap();
        assert!(store.get(&chunk).is_none());
        assert!(!store.has(&chunk));
        assert!(blob::read_all(&store, &root).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collection_keeps_what_the_kept_roots_reach_and_deletes_the_rest() {
        use agentspaces::wire::cbor::{self, Value};
        use agentspaces::wire::pdt::champ::PMap;
        let dir = std::env::temp_dir().join(format!("filenodes-collect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = FileNodes::open(&dir).unwrap();
        let blob = |seed: u32| -> Vec<u8> { (0..300_000u32).map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 9) as u8).collect() };
        let kept_blob = blob::write_bytes(&blob(1), &mut Flusher::new(&store)).unwrap().root;
        let gone_blob = blob::write_bytes(&blob(2), &mut Flusher::new(&store)).unwrap().root;
        let mut map = PMap::empty();
        for i in 0..200 {
            map = map.assoc(&store, &cbor::encode(&Value::from(format!("k{i}").as_str())), &cbor::encode(&Value::from(i as i64))).unwrap();
        }
        let (kept_map, _) = map.commit(&store).unwrap();
        let old = PMap::load(&store, &kept_map).unwrap().assoc(&store, &cbor::encode(&Value::from("k0")), &cbor::encode(&Value::from("changed"))).unwrap();
        let (old_map, _) = old.commit(&store).unwrap();
        let before = store.len();

        let done = store.collect(&[kept_map.clone(), kept_blob.clone(), "not-held".to_string()]);
        assert!(done.nodes > 0 && done.bytes > 0, "{done:?}");
        assert_eq!(store.len(), before - done.nodes);
        assert_eq!(blob::read_all(&store, &kept_blob).unwrap(), blob(1), "a kept blob reads whole");
        assert!(PMap::load(&store, &kept_map).unwrap().items(&store).unwrap().len() == 200, "a kept map reads whole");
        assert!(blob::read_all(&store, &gone_blob).is_err(), "an unkept blob is gone");
        assert!(!store.has(&old_map), "an unkept version's root is gone");
        let reopened = FileNodes::open(&dir).unwrap();
        assert_eq!(reopened.len(), store.len(), "deleted on disk, not only in memory");
        assert_eq!(store.collect(&[kept_map, kept_blob]).nodes, 0, "a second collection finds nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
