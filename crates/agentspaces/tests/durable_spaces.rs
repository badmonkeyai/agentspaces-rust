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

//! A space's durable copy (a saved copy, SPEC §7.3; Java `ReplicatedSpace.exportState`
//! and `importState`): `Peer::export_space` then `Peer::import_space` into a fresh peer, on a
//! network of its own so nothing reaches it but the copy, brings back what was held; a changed
//! entry is refused and the others kept; an entry whose lease ended meanwhile stays gone.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use agentspaces::clock::{SharedClock, SystemClock};
use agentspaces::group::GroupSpec;
use agentspaces::peer::Peer;
use agentspaces::space::{EntryView, Fleet, Lease, Template};
use agentspaces::transport::memory::MemoryNetwork;
use agentspaces::wire::cbor::{Map, Value};
use agentspaces::wire::cbor_map;
use agentspaces::wire::identity::Identity;
use agentspaces::wire::ids;
use support::{FakeSeed, config};

const SEED: &str = "127.0.0.1:7801";
const FOUNDING: &str = "agentspaces-rust-durable-spaces";
const SPACE: &str = "notes";
const NOTE: &str = "com.acme.Note#v1";

fn system() -> SharedClock {
    Arc::new(SystemClock)
}

/// One peer joined through a relaying seed on a network of its own.
async fn alone() -> (Fleet, FakeSeed) {
    let network = MemoryNetwork::new();
    let founding = GroupSpec::FoundingText(FOUNDING.to_owned());
    let seed = FakeSeed::start_relay(
        &network,
        SEED,
        &ids::group_id_from_founding(FOUNDING.as_bytes()),
        system(),
    );
    let identity = Identity::generate().expect("identity");
    let peer = Peer::start(config(&network, identity, founding, &[SEED], system()))
        .await
        .expect("the peer starts");
    (Fleet::from_peer(peer), seed)
}

async fn write(fleet: &Fleet, topic: &str, lease: &str) {
    fleet
        .space(SPACE)
        .write_value(
            NOTE,
            cbor_map! { "topic" => topic },
            Lease::parse(lease).expect("a lease"),
            Map::new(),
        )
        .await
        .expect("write");
}

async fn topics(fleet: &Fleet) -> Vec<String> {
    let views = fleet
        .space(SPACE)
        .read_all(&Template::new(NOTE), 10)
        .await
        .expect("read_all");
    let mut out: Vec<String> = views.iter().map(topic).collect();
    out.sort();
    out
}

fn topic(view: &EntryView) -> String {
    view.payload()
        .get("topic")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Replaces the one occurrence of `from` in `bytes` by `to`, of the same length.
fn patch(bytes: &mut [u8], from: &str, to: &str) {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from.as_bytes())
        .expect("the text is in the copy");
    bytes[at..at + to.len()].copy_from_slice(to.as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exported_space_imported_by_a_fresh_peer_brings_its_entries_back() {
    let (a, _seed_a) = alone().await;
    write(&a, "kept-one", "10m").await;
    write(&a, "kept-two", "10m").await;
    let state = a.peer().export_space(SPACE).await.expect("held");
    assert!(!state.is_empty());
    a.close().await.expect("close");

    let (b, _seed_b) = alone().await;
    assert!(topics(&b).await.is_empty(), "nothing but the copy reaches it");
    assert_eq!(b.peer().import_space(SPACE, state.clone()).await, Some(2));
    assert_eq!(topics(&b).await, ["kept-one", "kept-two"]);
    assert_eq!(
        b.peer().import_space(SPACE, state).await,
        Some(0),
        "a second import changes nothing"
    );
    assert_eq!(b.peer().export_space("never-opened").await, None);
    b.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_entry_in_an_imported_copy_is_refused_and_the_others_kept() {
    let (a, _seed_a) = alone().await;
    write(&a, "honest-entry", "10m").await;
    write(&a, "alpha-original", "10m").await;
    let mut state = a.peer().export_space(SPACE).await.expect("held");
    a.close().await.expect("close");
    patch(&mut state, "alpha-original", "alpha-tampered");

    let (b, _seed_b) = alone().await;
    topics(&b).await;
    assert_eq!(b.peer().import_space(SPACE, state).await, Some(1));
    assert_eq!(topics(&b).await, ["honest-entry"]);
    b.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_whose_lease_ended_before_the_import_is_not_taken() {
    let (a, _seed_a) = alone().await;
    write(&a, "long-lived", "10m").await;
    write(&a, "short-lived", "1s").await;
    let state = a.peer().export_space(SPACE).await.expect("held");
    a.close().await.expect("close");
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    let (b, _seed_b) = alone().await;
    // Not opened by a read first: the import opens it.
    b.peer().import_space(SPACE, state).await.expect("decodes");
    assert_eq!(topics(&b).await, ["long-lived"]);
    b.close().await.expect("close");
}

/// A space exported in parts (each a delta of its own, for a copy past the frame cap) comes back
/// whole when each part is imported in turn; claims are not split from their states.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_exported_in_parts_comes_back_whole() {
    let (a, _seed_a) = alone().await;
    for i in 0..12 {
        write(&a, &format!("note-{i:02}-{}", "x".repeat(400)), "10m").await;
    }
    let parts = a.peer().export_space_parts(SPACE, 2_000).await.expect("held");
    assert!(parts.len() > 1, "small parts: {} of them", parts.len());
    let whole = a.peer().export_space(SPACE).await.expect("held");
    assert!(parts.iter().all(|p| p.len() < whole.len()));
    a.close().await.expect("close");

    let (b, _seed_b) = alone().await;
    let mut applied = 0;
    for part in parts {
        applied += b.peer().import_space(SPACE, part).await.expect("each part decodes");
    }
    assert_eq!(applied, 12);
    let all = b.space(SPACE).read_all(&Template::new(NOTE), 50).await.expect("read_all");
    assert_eq!(all.len(), 12, "every entry back");
    assert_eq!(b.peer().export_space_parts("never-opened", 2_000).await, None);
    b.close().await.expect("close");
}
