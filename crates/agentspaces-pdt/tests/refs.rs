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

//! Refs between Rust members: a swap one member writes reads at another, concurrent swaps of
//! different keys merge with neither lost, a key both change takes the later head, and a removal
//! survives the merge.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use agentspaces::clock::SystemClock;
use agentspaces::content::{Content, ContentConfig};
use agentspaces::group::GroupSpec;
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig};
use agentspaces::transport::memory::MemoryNetwork;
use agentspaces::wire::cbor::{self, Value};
use agentspaces::wire::identity::Identity;
use agentspaces::wire::pdt::store::MemoryNodes;
use agentspaces_pdt::{Pdt, PdtConfig, Ref};

const FOUNDING: &str = "agentspaces-rust-pdt-refs";

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn text(t: &str) -> Vec<u8> {
    cbor::encode(&Value::from(t))
}

struct Net {
    network: MemoryNetwork,
    hub: Peer,
    address: String,
}

impl Net {
    async fn start(address: &str) -> Net {
        let network = MemoryNetwork::new();
        let mut config = PeerConfig::new(Identity::generate().expect("id"), GroupSpec::FoundingText(FOUNDING.to_owned()));
        config.clock = Arc::new(SystemClock);
        config = config.listen_on(ListenerSpec::bound(Arc::new(network.listen(address))));
        config.listen.anti_entropy_period = Some(Duration::from_millis(200));
        let hub = Peer::start(config).await.expect("hub");
        Net { network, hub, address: address.to_string() }
    }

    async fn member(&self) -> Pdt {
        self.member_with(PdtConfig { load_timeout: Duration::from_secs(5), ..PdtConfig::default() }).await
    }

    async fn member_with(&self, pdt_config: PdtConfig) -> Pdt {
        let mut config = PeerConfig::new(Identity::generate().expect("id"), GroupSpec::FoundingText(FOUNDING.to_owned()));
        config.seeds = vec![self.address.parse().expect("seed")];
        config.dialers = vec![Arc::new(self.network.dialer())];
        config.clock = Arc::new(SystemClock);
        config.reconnect_interval = Duration::from_millis(50);
        let peer = Peer::start(config).await.expect("member");
        let id = peer.peer_id().to_owned();
        let hub = self.hub.clone();
        eventually("the hub links the member", || {
            let (hub, id) = (hub.clone(), id.clone());
            async move { hub.linked_members().await.contains(&id) }
        })
        .await;
        let content = Content::start(
            peer,
            Arc::new(MemoryNodes::new()),
            ContentConfig { tick: Duration::from_millis(50), request_timeout: Duration::from_secs(2), ..ContentConfig::default() },
        )
        .await
        .expect("content");
        let pdt = Pdt::new(content, pdt_config);
        pdt.spawn_ticker(Duration::from_millis(200));
        pdt
    }
}

async fn value_of(r: &Ref, pdt: &Pdt, key: &str) -> Option<Vec<u8>> {
    let map = r.deref_map().await.ok()?;
    map.get(&**pdt.nodes(), &text(key)).ok().flatten()
}

async fn sees(r: &Ref, pdt: &Pdt, key: &str, want: Option<&str>) {
    let want = want.map(text);
    eventually(&format!("{key} reads {want:?}"), || {
        let (r, pdt, want) = (r.clone(), pdt.clone(), want.clone());
        async move { value_of(&r, &pdt, key).await == want }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn swaps_read_across_members_and_concurrent_swaps_merge() {
    let net = Net::start("127.0.0.1:7851").await;
    let alice = net.member().await;
    let bob = net.member().await;
    let (a, b) = (alice.map_ref("facts").expect("ref"), bob.map_ref("facts").expect("ref"));

    // one writer, one reader
    let first = a.swap_map(|nodes, m| m.assoc(nodes, &text("k1"), &text("one"))).await.expect("swap");
    assert!(first.entry.is_some() && first.inline_bytes > 0, "{first:?}");
    sees(&b, &bob, "k1", Some("one")).await;
    let unchanged = a.swap_map(|nodes, m| m.assoc(nodes, &text("k1"), &text("one"))).await.expect("swap");
    assert!(unchanged.entry.is_none(), "an unchanged value writes no head");

    // bob builds on alice's head
    b.swap_map(|nodes, m| m.assoc(nodes, &text("k2"), &text("two"))).await.expect("swap");
    sees(&a, &alice, "k2", Some("two")).await;
    sees(&a, &alice, "k1", Some("one")).await;

    // concurrent swaps of different keys: both survive at both members
    let (ra, rb) = tokio::join!(
        a.swap_map(|nodes, m| m.assoc(nodes, &text("ka"), &text("from alice"))),
        b.swap_map(|nodes, m| m.assoc(nodes, &text("kb"), &text("from bob"))),
    );
    ra.expect("alice");
    rb.expect("bob");
    for (r, pdt) in [(&a, &alice), (&b, &bob)] {
        sees(r, pdt, "ka", Some("from alice")).await;
        sees(r, pdt, "kb", Some("from bob")).await;
        sees(r, pdt, "k1", Some("one")).await;
        sees(r, pdt, "k2", Some("two")).await;
    }

    // a removal on one side and an addition on the other: the removal holds after the merge
    let (ra, rb) = tokio::join!(
        a.swap_map(|nodes, m| m.dissoc(nodes, &text("k1"))),
        b.swap_map(|nodes, m| m.assoc(nodes, &text("k3"), &text("three"))),
    );
    ra.expect("alice");
    rb.expect("bob");
    for (r, pdt) in [(&a, &alice), (&b, &bob)] {
        sees(r, pdt, "k1", None).await;
        sees(r, pdt, "k3", Some("three")).await;
    }

    // a key both change at once: every member settles on the same value
    let (ra, rb) = tokio::join!(
        a.swap_map(|nodes, m| m.assoc(nodes, &text("both"), &text("alice"))),
        b.swap_map(|nodes, m| m.assoc(nodes, &text("both"), &text("bob"))),
    );
    ra.expect("alice");
    rb.expect("bob");
    eventually("both members agree on the contested key", || {
        let (a, b, alice, bob) = (a.clone(), b.clone(), alice.clone(), bob.clone());
        async move {
            let (x, y) = (value_of(&a, &alice, "both").await, value_of(&b, &bob, "both").await);
            x.is_some() && x == y
        }
    })
    .await;
    // Both members agreeing on the value does not mean both hold both heads: a member that holds only its own
    // head reads its own value, and the other, holding both, may read the same one as the later head. The merge
    // below would then name one head as its base and leave the other live, two heads for good (seen once as a
    // timeout of this test). Wait until both hold the same heads.
    eventually("both members hold the same heads", || {
        let (a, b) = (a.clone(), b.clone());
        async move {
            let roots = |heads: Vec<agentspaces_pdt::Head>| {
                let mut roots: Vec<String> = heads.into_iter().map(|h| h.root).collect();
                roots.sort();
                roots
            };
            match (a.heads().await, b.heads().await) {
                (Ok(x), Ok(y)) => !x.is_empty() && roots(x) == roots(y),
                _ => false,
            }
        }
    })
    .await;
    // the merged values converge on one root once a member writes the merge
    a.swap_map(|nodes, m| m.assoc(nodes, &text("settled"), &text("yes"))).await.expect("settle");
    eventually("one root everywhere", || {
        let (a, b) = (a.clone(), b.clone());
        async move {
            match (a.heads().await, b.heads().await) {
                (Ok(x), Ok(y)) => x.len() == 1 && y.len() == 1 && x[0].root == y[0].root,
                _ => false,
            }
        }
    })
    .await;
    assert_eq!(a.stats().await.heads_ignored, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_delta_moves_by_the_tree_exchange() {
    let net = Net::start("127.0.0.1:7852").await;
    let alice = net.member().await;
    let bob = net.member().await;
    let (a, b) = (alice.map_ref("big").expect("ref"), bob.map_ref("big").expect("ref"));
    let swapped = a
        .swap_map(|nodes, mut m| {
            for i in 0..2000 {
                m = m.assoc(nodes, &text(&format!("key-{i}")), &text(&format!("value number {i}")))?;
            }
            Ok(m)
        })
        .await
        .expect("swap");
    assert_eq!(swapped.inline_bytes, 0, "a delta past 32 KiB travels by the tree exchange");
    sees(&b, &bob, "key-1999", Some("value number 1999")).await;
    let map = b.deref_map().await.expect("deref");
    assert_eq!(map.count(), 2000);
}

/// The order of cancels across owners (PD-R-03, PD-R-06; Java's `CancelOrderTest`): alice writes P, bob writes C over
/// P and D over C, and bob withdraws C, superseded by his own swap, at once (a zero grace) while alice still holds P
/// live, as she does until her own swap supersedes it. C waits while P, a version it supersedes, is live; withdrawn
/// first, it left P superseded through no live entry, a head again on every member.
#[tokio::test(flavor = "multi_thread")]
async fn a_successor_withdrawn_before_its_superseded_parent_leaves_no_parent_as_a_head() {
    let net = Net::start("127.0.0.1:7853").await;
    let alice = net.member().await;
    let bob = net
        .member_with(PdtConfig { load_timeout: Duration::from_secs(5), cancel_grace: Duration::ZERO, ..PdtConfig::default() })
        .await;
    let (a, b) = (alice.map_ref("facts").expect("ref"), bob.map_ref("facts").expect("ref"));
    let p = a.swap_map(|nodes, m| m.assoc(nodes, &text("base"), &text("p"))).await.expect("swap").root;
    sees(&b, &bob, "base", Some("p")).await;
    let c = b.swap_map(|nodes, m| m.assoc(nodes, &text("kc"), &text("c"))).await.expect("swap").root;
    let d = b.swap_map(|nodes, m| m.assoc(nodes, &text("kd"), &text("d"))).await.expect("swap").root;
    assert_ne!(c, p);
    bob.tick().await; // C's grace is over: withdrawn now, unless P still needs it
    let heads: Vec<String> = b.heads().await.expect("heads").into_iter().map(|h| h.root).collect();
    assert_eq!(heads, vec![d.clone()], "D alone, no superseded version a head again");
    let value = b.deref_map().await.expect("deref");
    for (key, want) in [("base", "p"), ("kc", "c"), ("kd", "d")] {
        assert_eq!(value.get(&**bob.nodes(), &text(key)).expect("get"), Some(text(want)), "{key}");
    }
}

// ------------------------------------------------------------------------------------------------
// Parity with Java's Refs (2026-12-14): the cancellation rule, the last loaded version, recorded
// heads, one failed chain batch per merge, and a tick that never waits behind a read.

use agentspaces::space::{EntryId, Lease, Space, Template};
use agentspaces::wire::pdt::champ::PMap;
use agentspaces::wire::pdt::pref::{self, PRef};
use agentspaces::wire::pdt::store::Nodes;

const PDT_SPACE: &str = "pdt";

fn quick() -> PdtConfig {
    PdtConfig { load_timeout: Duration::from_millis(300), cancel_grace: Duration::ZERO, ..PdtConfig::default() }
}

fn space_of(pdt: &Pdt) -> Space {
    pdt.content().peer().space(PDT_SPACE)
}

/// A map value built in `nodes`, with every node it wrote as (CID, bytes).
fn value_in(nodes: &dyn Nodes, pairs: &[(&str, &str)]) -> (String, Vec<(String, Vec<u8>)>, u64) {
    let mut map = PMap::empty();
    for (k, v) in pairs {
        map = map.assoc(nodes, &text(k), &text(v)).expect("assoc");
    }
    let (root, written) = map.commit(nodes).expect("commit");
    (root, written.iter().map(|(c, d)| (c.to_string(), d.to_vec())).collect(), map.count())
}

fn bytes_of(nodes: &[(String, Vec<u8>)]) -> Vec<Vec<u8>> {
    nodes.iter().map(|(_, d)| d.clone()).collect()
}

/// Writes a head by hand: inline nodes when given, and a `pdt.ancestry` attribute when given.
async fn write_head(
    space: &Space,
    root: &str,
    base: &[String],
    seq: i64,
    size: u64,
    inline: Option<Vec<Vec<u8>>>,
    ancestry: Option<&str>,
) -> EntryId {
    let mut record = PRef::new("facts", pref::KIND_MAP, root, base.to_vec(), seq, size as i64);
    record.nodes = inline;
    if let Some(vg) = ancestry {
        record.set_attr(pref::ANCESTRY_ATTR, vg);
    }
    assert!(record.violation().is_none(), "{:?}", record.violation());
    space
        .write_value(pref::PREF_TYPE, record.to_value(), Lease::from_millis(600_000).expect("lease"), record.tags())
        .await
        .expect("write")
}

/// The roots of the live head entries a member holds.
async fn live_roots(pdt: &Pdt) -> Vec<String> {
    let template = Template::new(pref::PREF_TYPE).tag_eq(pref::NAME_TAG, "facts");
    let mut roots: Vec<String> = space_of(pdt)
        .read_all(&template, 4096)
        .await
        .expect("read")
        .into_iter()
        .filter_map(|e| PRef::decode(&cbor::encode(e.payload())).map(|r| r.root))
        .collect();
    roots.sort();
    roots
}

async fn head_roots(r: &Ref) -> Vec<String> {
    r.heads().await.expect("heads").into_iter().map(|h| h.root).collect()
}

/// Item 1: a writer cancels a version of its own that another writer superseded, after the grace,
/// as every other implementation does; it used to withdraw only what its own swaps superseded,
/// so the version stayed live, renewed, for the life of the process.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_another_writer_superseded_is_cancelled_by_its_writer_after_the_grace() {
    let net = Net::start("127.0.0.1:7854").await;
    let alice = net.member_with(quick()).await;
    let bob = net.member().await;
    let (a, b) = (alice.map_ref("facts").expect("ref"), bob.map_ref("facts").expect("ref"));
    let p = a.swap_map(|nodes, m| m.assoc(nodes, &text("base"), &text("p"))).await.expect("swap").root;
    sees(&b, &bob, "base", Some("p")).await;
    let q = b.swap_map(|nodes, m| m.assoc(nodes, &text("kq"), &text("q"))).await.expect("swap").root;
    eventually("alice holds Q as the one head", || {
        let (a, q) = (a.clone(), q.clone());
        async move { head_roots(&a).await == vec![q] }
    })
    .await;
    alice.tick().await; // the grace (zero here) is over: P goes, with no lease to wait out
    assert_eq!(live_roots(&alice).await, vec![q.clone()], "alice cancelled P, which bob superseded");
    assert_ne!(p, q);
}

/// Item 2, as Java's `LastLoadedVersionTest`: while every live head is still loading, a read
/// answers the last version it loaded, not the empty value.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_answers_the_last_loaded_version_while_every_live_head_is_still_loading() {
    let net = Net::start("127.0.0.1:7855").await;
    let writer = net.member_with(quick()).await;
    let reader = net.member_with(quick()).await;
    let r = reader.map_ref("facts").expect("ref");
    let held = MemoryNodes::new();
    let (v1, v1_nodes, v1_size) = value_in(&held, &[("alpha", "1")]);
    let h1 = write_head(&space_of(&writer), &v1, &[], 1, v1_size, Some(bytes_of(&v1_nodes)), None).await;
    eventually("the reader loads v1", || {
        let (r, v1) = (r.clone(), v1.clone());
        async move { head_roots(&r).await == vec![v1] }
    })
    .await;
    // v2 supersedes v1 and no member serves it; the writer cancels v1
    let detached = MemoryNodes::new();
    let (v2, v2_nodes, v2_size) = value_in(&detached, &[("alpha", "1"), ("gamma", "3")]);
    write_head(&space_of(&writer), &v2, std::slice::from_ref(&v1), 2, v2_size, None, None).await;
    space_of(&writer).cancel(&h1).await.expect("cancel");
    eventually("only v2 is live at the reader", || {
        let (reader, v2) = (reader.clone(), v2.clone());
        async move { live_roots(&reader).await == vec![v2] }
    })
    .await;
    assert_eq!(head_roots(&r).await, vec![v1.clone()], "the last loaded heads");
    assert_eq!(value_of(&r, &reader, "alpha").await, Some(text("1")), "the last loaded version, not the empty map");
    // the fetch lands: the newer version is the read's at once
    for (cid, bytes) in &v2_nodes {
        reader.nodes().put_verified(cid, bytes).unwrap_or_else(|e| panic!("node {cid}: {e}"));
    }
    assert_eq!(head_roots(&r).await, vec![v2.clone()]);
    assert_eq!(value_of(&r, &reader, "gamma").await, Some(text("3")));
}

/// Item 2: a reader that never loaded a version still reads the empty value.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_never_loaded_a_version_still_reads_the_empty_value() {
    let net = Net::start("127.0.0.1:7856").await;
    let writer = net.member_with(quick()).await;
    let reader = net.member_with(quick()).await;
    let r = reader.map_ref("facts").expect("ref");
    let (v1, _, size) = value_in(&MemoryNodes::new(), &[("alpha", "1")]);
    write_head(&space_of(&writer), &v1, &[], 1, size, None, None).await;
    eventually("v1 is live at the reader", || {
        let (reader, v1) = (reader.clone(), v1.clone());
        async move { live_roots(&reader).await == vec![v1] }
    })
    .await;
    assert!(head_roots(&r).await.is_empty());
    assert_eq!(r.deref_map().await.expect("deref").count(), 0);
}

/// Item 2: a swap while the newer version loads continues from the last loaded version.
#[tokio::test(flavor = "multi_thread")]
async fn a_swap_while_the_newer_version_loads_continues_from_the_last_loaded_version() {
    let net = Net::start("127.0.0.1:7857").await;
    let writer = net.member_with(quick()).await;
    let reader = net.member_with(quick()).await;
    let r = reader.map_ref("facts").expect("ref");
    let (v1, v1_nodes, v1_size) = value_in(&MemoryNodes::new(), &[("alpha", "1")]);
    let h1 = write_head(&space_of(&writer), &v1, &[], 1, v1_size, Some(bytes_of(&v1_nodes)), None).await;
    eventually("the reader loads v1", || {
        let (r, v1) = (r.clone(), v1.clone());
        async move { head_roots(&r).await == vec![v1] }
    })
    .await;
    let (v2, _, v2_size) = value_in(&MemoryNodes::new(), &[("alpha", "1"), ("gamma", "3")]);
    write_head(&space_of(&writer), &v2, std::slice::from_ref(&v1), 2, v2_size, None, None).await;
    space_of(&writer).cancel(&h1).await.expect("cancel");
    eventually("only v2 is live at the reader", || {
        let (reader, v2) = (reader.clone(), v2.clone());
        async move { live_roots(&reader).await == vec![v2] }
    })
    .await;
    let mine = r.swap_map(|nodes, m| m.assoc(nodes, &text("beta"), &text("2"))).await.expect("swap");
    assert_eq!(mine.seq, 2, "the swap read v1");
    let value = PMap::load(&**reader.nodes(), &mine.root).expect("load");
    assert_eq!(value.get(&**reader.nodes(), &text("alpha")).expect("get"), Some(text("1")), "the swap read v1, not the empty map");
    assert_eq!(value.get(&**reader.nodes(), &text("beta")).expect("get"), Some(text("2")));
}

/// Item 3: a merge whose walk needs chain nodes nobody serves asks once; after the first failed
/// batch the rest of the walk reads what it holds (Java's `ChainReader`), so a merge costs one
/// load timeout, not one per missing node.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_stops_fetching_chain_nodes_after_the_first_failed_batch() {
    let net = Net::start("127.0.0.1:7858").await;
    let writer = net.member_with(quick()).await;
    let reader = net.member_with(quick()).await;
    let r = reader.map_ref("facts").expect("ref");
    let scratch = MemoryNodes::new();
    let unknown = |label: &str| agentspaces::wire::pdt::cid::of(label.as_bytes(), agentspaces::wire::pdt::cid::DAG_CBOR);
    let mut heads = Vec::new();
    for (key, base, vg) in [("one", unknown("x1"), unknown("vg-1")), ("two", unknown("x2"), unknown("vg-2"))] {
        let (root, nodes, size) = value_in(&scratch, &[(key, key)]);
        write_head(&space_of(&writer), &root, &[base], 2, size, Some(bytes_of(&nodes)), Some(&vg)).await;
        heads.push(root);
    }
    heads.sort();
    eventually("both heads load at the reader", || {
        let (r, heads) = (r.clone(), heads.clone());
        async move {
            let mut got = head_roots(&r).await;
            got.sort();
            got == heads
        }
    })
    .await;
    let before = r.stats().await.chain_fetches;
    r.deref_map().await.expect("deref");
    assert_eq!(r.stats().await.chain_fetches - before, 1, "one failed chain batch, then no more for this merge");
}

/// Item 3: the tick never waits behind a read that holds the ref while a head loads.
#[tokio::test(flavor = "multi_thread")]
async fn the_tick_passes_over_a_ref_a_read_holds() {
    let net = Net::start("127.0.0.1:7859").await;
    let writer = net.member_with(quick()).await;
    let reader = net
        .member_with(PdtConfig { load_timeout: Duration::from_secs(5), ..PdtConfig::default() })
        .await;
    let r = reader.map_ref("facts").expect("ref");
    let (v1, _, size) = value_in(&MemoryNodes::new(), &[("alpha", "1")]);
    write_head(&space_of(&writer), &v1, &[], 1, size, None, None).await;
    eventually("v1 is live at the reader", || {
        let (reader, v1) = (reader.clone(), v1.clone());
        async move { live_roots(&reader).await == vec![v1] }
    })
    .await;
    let read = tokio::spawn({
        let r = r.clone();
        async move { r.deref_map().await.map(|m| m.count()) }
    });
    eventually("the read holds the ref", || {
        let r = r.clone();
        async move { tokio::time::timeout(Duration::from_millis(20), r.stats()).await.is_err() }
    })
    .await;
    let started = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(2), reader.tick()).await.expect("the tick waited behind the read");
    assert!(started.elapsed() < Duration::from_secs(2));
    read.abort();
}

/// Item 3: a reader records every head entry as it arrives, a version written and cancelled
/// between two of its reads included (Java's `toHead` on each head event), so a later merge walks
/// past that version from its own record and asks the swarm for no chain node.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_written_and_cancelled_between_two_reads_is_known_from_its_record() {
    let net = Net::start("127.0.0.1:7860").await;
    let alice = net.member_with(quick()).await;
    let rob = net.member_with(quick()).await;
    let (a, r) = (alice.map_ref("facts").expect("ref"), rob.map_ref("facts").expect("ref"));
    let (v0, v0_nodes, v0_size) = value_in(&MemoryNodes::new(), &[("base", "0")]);
    let h0 = write_head(&space_of(&rob), &v0, &[], 1, v0_size, Some(bytes_of(&v0_nodes)), None).await;
    for (who, handle) in [("alice", &a), ("rob", &r)] {
        eventually(&format!("{who} loads v0"), || {
            let (handle, v0) = (handle.clone(), v0.clone());
            async move { head_roots(&handle).await == vec![v0] }
        })
        .await;
    }
    // between rob's reads: alice writes v1 and v2, v0 goes, and alice cancels v1
    a.swap_map(|nodes, m| m.assoc(nodes, &text("k1"), &text("1"))).await.expect("swap");
    let v2 = a.swap_map(|nodes, m| m.assoc(nodes, &text("k2"), &text("2"))).await.expect("swap").root;
    space_of(&rob).cancel(&h0).await.expect("cancel");
    eventually("alice cancels v1 once v0 is gone", || {
        let (alice, v2) = (alice.clone(), v2.clone());
        async move {
            alice.tick().await;
            live_roots(&alice).await == vec![v2]
        }
    })
    .await;
    eventually("only v2 is live at rob", || {
        let (rob, v2) = (rob.clone(), v2.clone());
        async move { live_roots(&rob).await == vec![v2] }
    })
    .await;
    // a fork off v0 that rob writes: the merge's common base is v0, two versions below v2
    let (x, x_nodes, x_size) = value_in(&MemoryNodes::new(), &[("base", "0"), ("kx", "x")]);
    write_head(&space_of(&rob), &x, std::slice::from_ref(&v0), 1, x_size, Some(bytes_of(&x_nodes)), None).await;
    let before = r.stats().await;
    for (key, want) in [("base", "0"), ("k1", "1"), ("k2", "2"), ("kx", "x")] {
        sees(&r, &rob, key, Some(want)).await;
    }
    let after = r.stats().await;
    assert_eq!(after.conflicts, before.conflicts, "merged against v0, no head taken whole");
    assert_eq!(after.chain_fetches, before.chain_fetches, "v1 was known from its record, so no chain node was asked for");
}

/// History (Java `Ref.history`): the earlier versions newest first, the current head left out; any version's map
/// reads back; the retention rule keeps the newest N or the young ones.
#[tokio::test(flavor = "multi_thread")]
async fn history_lists_earlier_versions_newest_first_and_each_reads_back() {
    let net = Net::start("127.0.0.1:7869").await;
    let alice = net.member().await;
    let r = alice.map_ref("history").expect("ref");
    let mut roots = Vec::new();
    for i in 0..4 {
        let value = format!("v{i}");
        let swapped = r
            .swap_map(|nodes, map| map.assoc(nodes, &text("file"), &text(&value)))
            .await
            .expect("swap");
        roots.push(swapped.root);
    }
    let heads: Vec<String> = r.heads().await.expect("heads").iter().map(|h| h.root.clone()).collect();
    assert_eq!(heads, vec![roots[3].clone()], "one current head");
    let history: Vec<String> = r.history(10).await.expect("history").iter().map(|h| h.root.clone()).collect();
    assert_eq!(history, vec![roots[2].clone(), roots[1].clone(), roots[0].clone()], "newest first, head left out");
    assert_eq!(r.history(2).await.expect("history").len(), 2, "bounded");
    for (i, root) in roots.iter().enumerate() {
        let map = r.version_map(root).await.expect("version");
        assert_eq!(map.get(&**alice.nodes(), &text("file")).unwrap(), Some(text(&format!("v{i}"))));
    }
    // retention: the newest 2 earlier versions, or anything younger than an hour (all of them here)
    assert_eq!(r.retained(2, Duration::ZERO, 100).await.expect("retained").len(), 3, "head + 2");
    assert_eq!(r.retained(0, Duration::from_secs(3600), 100).await.expect("retained").len(), 4, "head + every young one");
}

/// PD-R-08: a ref survives its writer's death. The writer's head lapses with nobody renewing it; a member
/// that holds its root complete rewrites it under its own signature, the value reads the same, and the
/// rewrite keeps the original stamp's merge order (Java `HeadLifecycleTest`).
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_head_is_rewritten_by_a_member_that_holds_its_root() {
    let net = Net::start("127.0.0.1:7870").await;
    let short = || PdtConfig { head_lease: Duration::from_secs(2), load_timeout: Duration::from_secs(5), ..PdtConfig::default() };
    let alice = net.member_with(short()).await;
    let bob = net.member_with(short()).await;
    let written = alice.map_ref("survives").expect("ref");
    let swapped = written
        .swap_map(|nodes, map| map.assoc(nodes, &text("file"), &text("kept")))
        .await
        .expect("swap");
    let followed = bob.map_ref("survives").expect("ref");
    sees(&followed, &bob, "file", Some("kept")).await;
    let original = followed.heads().await.expect("heads");
    assert_eq!(original.len(), 1);
    let alice_id = alice.content().peer().peer_id().to_owned();
    assert_eq!(original[0].issuer, alice_id);

    // The writer goes away; its head is no longer renewed and lapses after its 2 s lease.
    let _ = alice.content().peer().close().await;
    drop(written);
    drop(alice);
    eventually("the follower rewrites the lapsed head", || {
        let followed = followed.clone();
        async move { followed.stats().await.heads_rewritten >= 1 }
    })
    .await;
    // Past another lease the rewrite is still live: the follower renews it as its own.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let heads = followed.heads().await.expect("heads");
    assert_eq!(heads.len(), 1, "one head: {heads:?}");
    assert_eq!(heads[0].root, swapped.root, "the same root");
    assert_eq!(heads[0].seq, original[0].seq, "the same seq");
    assert_eq!(heads[0].issuer, alice_id, "the original issuer orders the merge");
    assert_eq!(value_of(&followed, &bob, "file").await, Some(text("kept")));
}
