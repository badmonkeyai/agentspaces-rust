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
//! The piece exchange of the content swarm between Rust members: a listening hub and dial-only
//! members, so pieces move from one dial-only member to another through the hub's relay.

use crate::support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agentspaces::clock::SystemClock;
use agentspaces::content::{Content, ContentConfig, ContentError, FetchOptions, FilePieces, MemoryPieces, PieceStore, PublishOptions};
use agentspaces::group::GroupSpec;
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig};
use agentspaces::transport::memory::MemoryNetwork;
use agentspaces::wire::identity::Identity;
use agentspaces::wire::pdt::store::MemoryNodes;
use support::eventually;

const FOUNDING: &str = "agentspaces-rust-content-artifacts";

fn bytes(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("content-artifacts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Net {
    network: MemoryNetwork,
    hub: Peer,
}

impl Net {
    async fn start(address: &str) -> Net {
        let network = MemoryNetwork::new();
        let mut config = PeerConfig::new(Identity::generate().expect("id"), GroupSpec::FoundingText(FOUNDING.to_owned()));
        config.clock = Arc::new(SystemClock);
        config = config.listen_on(ListenerSpec::bound(Arc::new(network.listen(address))));
        config.listen.anti_entropy_period = Some(Duration::from_millis(200));
        Net { network, hub: Peer::start(config).await.expect("hub") }
    }

    async fn member(&self, address: &str, pieces: Arc<dyn PieceStore>) -> Content {
        self.member_as(address, pieces, Identity::generate().expect("id")).await
    }

    /// A member under a given identity: a restart of the same member keeps its identity.
    async fn member_as(&self, address: &str, pieces: Arc<dyn PieceStore>, identity: Identity) -> Content {
        let mut config = PeerConfig::new(identity, GroupSpec::FoundingText(FOUNDING.to_owned()));
        config.seeds = vec![address.parse().expect("seed")];
        config.dialers = vec![Arc::new(self.network.dialer())];
        config.clock = Arc::new(SystemClock);
        config.reconnect_interval = Duration::from_millis(50);
        let peer = Peer::start(config).await.expect("member");
        let (id, hub) = (peer.peer_id().to_owned(), self.hub.clone());
        eventually("the hub links the member", || {
            let (hub, id) = (hub.clone(), id.clone());
            async move { hub.linked_members().await.contains(&id) }
        })
        .await;
        let config = ContentConfig { request_timeout: Duration::from_secs(2), tick: Duration::from_millis(50), ..ContentConfig::default() };
        Content::start_with(peer, Arc::new(MemoryNodes::new()), pieces, config).await.expect("content")
    }
}

fn read(c: &Content, root: &str) -> Vec<u8> {
    let mut out = Vec::new();
    c.read_artifact(root, &mut out).expect("the artifact reads");
    out
}

fn small_pieces() -> PublishOptions {
    PublishOptions { piece_size: 64 * 1024, ..PublishOptions::default() }
}

#[tokio::test(flavor = "multi_thread")]
async fn artifacts_move_between_members_and_survive_a_restart() {
    let address = "127.0.0.1:7861";
    let net = Net::start(address).await;
    let alice = net.member(address, Arc::new(MemoryPieces::new())).await;
    let bob = net.member(address, Arc::new(MemoryPieces::new())).await;
    let dir = scratch("files");

    // an artifact whose table rides inline (46 pieces), and one whose table is a block (80 pieces)
    let small = bytes(3_000_000, 1);
    let large = bytes(80 * 64 * 1024 - 7, 2);
    std::fs::write(dir.join("small.bin"), &small).unwrap();
    std::fs::write(dir.join("large.bin"), &large).unwrap();
    let ms = alice.publish_file(&dir.join("small.bin"), small_pieces()).await.expect("small");
    let ml = alice.publish_file(&dir.join("large.bin"), small_pieces()).await.expect("large");
    assert!(ms.table.is_some() && ml.table.is_none() && ml.table_ref.is_some());
    let opts = || FetchOptions { timeout: Some(Duration::from_secs(60)), ..FetchOptions::default() };
    bob.fetch_artifact(&ms.root, opts()).await.expect("bob small");
    bob.fetch_artifact(&ml.root, opts()).await.expect("bob large");
    assert_eq!(read(&bob, &ms.root), small);
    assert_eq!(read(&bob, &ml.root), large);

    // carol, with a durable piece store, fetches from both holders
    let store_dir = scratch("carol-store");
    let carol = net.member(address, Arc::new(FilePieces::open(&store_dir, 1 << 30).unwrap())).await;
    let report = carol.fetch_artifact(&ml.root, opts()).await.expect("carol large");
    assert_eq!(read(&carol, &ml.root), large);
    assert!(report.requests >= 80, "{report:?}");
    let served = alice.counters().await.unwrap().pieces_served + bob.counters().await.unwrap().pieces_served;
    assert!(served >= 80 + 46 + 80);

    // a file published in place stops serving once it changes
    let place = dir.join("in-place.bin");
    std::fs::write(&place, bytes(500_000, 3)).unwrap();
    let mp = alice
        .publish_file(&place, PublishOptions { in_place: true, ..small_pieces() })
        .await
        .expect("in place");
    bob.fetch_artifact(&mp.root, opts()).await.expect("bob in place");
    std::fs::write(&place, b"changed").unwrap();
    let dave = net.member(address, Arc::new(MemoryPieces::new())).await;
    bob.close().await.unwrap();
    let late = dave.fetch_artifact(&mp.root, FetchOptions { timeout: Some(Duration::from_secs(3)), ..FetchOptions::default() }).await;
    assert!(matches!(late, Err(ContentError::TimedOut { .. })), "{late:?}");

    // carol restarts over her store; with alice and bob gone she alone serves the large artifact
    carol.close().await.unwrap();
    alice.close().await.unwrap();
    let carol = net.member(address, Arc::new(FilePieces::open(&store_dir, 1 << 30).unwrap())).await;
    assert!(carol.artifacts().iter().any(|a| a.manifest.root == ml.root && a.held == 80));
    dave.fetch_artifact(&ml.root, opts()).await.expect("dave from carol after her restart");
    assert_eq!(read(&dave, &ml.root), large);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&store_dir);
}

/// `Content::release_artifact`: a released artifact is withdrawn (no holder left for the others),
/// its pieces leave the store, and a restart over the same store does not hold it again, while
/// an artifact not released is held again as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_artifact_is_withdrawn_and_not_held_again_after_a_restart() {
    let address = "127.0.0.1:7862";
    let net = Net::start(address).await;
    let store_dir = scratch("release-store");
    let alice_identity = Identity::generate().expect("id");
    let alice = net.member_as(address, Arc::new(FilePieces::open(&store_dir, 1 << 30).unwrap()), alice_identity.clone()).await;
    let bob = net.member(address, Arc::new(MemoryPieces::new())).await;
    let dir = scratch("release-files");
    std::fs::write(dir.join("copy.txt"), bytes(200_000, 4)).unwrap();
    std::fs::write(dir.join("kept.txt"), bytes(200_000, 5)).unwrap();
    let copy = alice.publish_file(&dir.join("copy.txt"), small_pieces()).await.expect("copy");
    let kept = alice.publish_file(&dir.join("kept.txt"), small_pieces()).await.expect("kept");
    let alice_id = alice.peer().peer_id().to_owned();
    eventually("bob sees alice hold the copy", || {
        let (bob, root, id) = (&bob, copy.root.clone(), alice_id.clone());
        async move { bob.holders(&root).await.unwrap_or_default().contains(&id) }
    })
    .await;

    assert!(alice.release_artifact(&copy.root).await.expect("release"), "it was held");
    assert!(!alice.release_artifact(&copy.root).await.expect("again"), "a second release finds nothing");
    assert!(!alice.artifacts().iter().any(|a| a.manifest.root == copy.root), "its pieces left the store");
    eventually("bob sees no holder of the released copy", || {
        let (bob, root) = (&bob, copy.root.clone());
        async move { bob.holders(&root).await.unwrap_or_default().is_empty() }
    })
    .await;

    alice.close().await.unwrap();
    let alice = net.member_as(address, Arc::new(FilePieces::open(&store_dir, 1 << 30).unwrap()), alice_identity).await;
    let roots: Vec<String> = alice.artifacts().iter().map(|a| a.manifest.root.clone()).collect();
    assert!(roots.contains(&kept.root), "an artifact not released is held again after a restart");
    assert!(!roots.contains(&copy.root), "a released one is not");

    // released after a restart: the manifest the first run wrote goes too, not only the new one
    let manifests = |c: &Content, root: String| {
        let space = c.peer().space(&ContentConfig::default().space);
        async move {
            let template = agentspaces::space::Template::new(agentspaces::content::MANIFEST_TYPE).tag_eq("root", root.as_str());
            space.read_all(&template, 16).await.map(|v| v.len()).unwrap_or(0)
        }
    };
    eventually("the restarted member holds both runs' manifests", || {
        let count = manifests(&alice, kept.root.clone());
        async move { count.await >= 2 }
    })
    .await;
    assert!(alice.release_artifact(&kept.root).await.expect("release kept"));
    let space = bob.peer().space(&ContentConfig::default().space);
    eventually("bob sees no manifest of the released artifact from either run", || {
        let (space, root) = (space.clone(), kept.root.clone());
        async move {
            let template = agentspaces::space::Template::new(agentspaces::content::MANIFEST_TYPE).tag_eq("root", root.as_str());
            space.read_all(&template, 16).await.map(|v| v.is_empty()).unwrap_or(false)
        }
    })
    .await;
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&store_dir);
}
