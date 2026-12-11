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

//! Read secrecy for `closed` spaces over the in-memory network (SPEC §7.5a *Read secrecy*, §5.3
//! *Gated streams*; srad/authorization.md D29, AZ-E-04, T15), the scenarios of Java's
//! `ReadSecrecyTest`: `f` founds the group and listens, `r` holds `reporter` (`read ledger`), `n`
//! is a plain member, and `w` holds `orders` (`write ledger/Order#v1 own`, no read), a drop box.
//! `ledger` and `vault` are closed, `jobs` guarded and `lobby` open. Each member opened its
//! spaces before the book counted (D27: the attach proceeds then and is served nothing), as the
//! Java fleet builds them. No test sleeps: each waits on a condition, or on the fleet's own count
//! of the rounds it ran.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agentspaces::clock::{Clock, SharedClock, SystemClock};
use agentspaces::group::GroupSpec;
use agentspaces::group::{self, Charter, MembershipPolicy};
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig, PeerError, WarrantsConfig};
use agentspaces::space::{EventKind, Lease, SpaceError, Template};
use agentspaces::transport::memory::{self, MemoryNetwork};
use agentspaces::transport::{BoxFuture, Channel, Dialer, TransportError};
use agentspaces::wire::cbor::{Map, Value};
use agentspaces::wire::filters::Matcher;
use agentspaces::wire::identity::Identity;
use agentspaces::wire::seed::Seed;
use agentspaces::wire::warrants::{
    self, CustomRole, Instant, Permission, Posture, RoleBook, RoleGrant, Serving, SpaceRule,
    WarrantsRecord,
};
use support::{LossyDialer, eventually};

const ADDRESS: &str = "127.0.0.1:7941";
const LINE: &str = "com.acme.LedgerLine#v1";
const ORDER: &str = "com.acme.Order#v1";
const JOB: &str = "com.acme.Job#v1";
const LEASE: i64 = 600_000;
const LEDGER_STREAM: &[u8] = b"space:ledger";
/// The base period of every peer's rounds: a quiet fleet stretches it up to 32 times (1.6 s).
const PERIOD: Duration = Duration::from_millis(50);
/// How long a flow that waits on a random partner's round may take: a quiet hub picks one of
/// its three members per stretched period.
const PATIENCE: Duration = Duration::from_secs(30);

/// Waits until `check` holds, up to `patience`, polling as [`eventually`] does: a condition,
/// never a fixed wait.
async fn within<F, Fut>(patience: Duration, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + patience;
    while !check().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn now() -> i64 {
    SystemClock.now_ms()
}

fn p(text: &str) -> Permission {
    Permission::parse(text).expect("a permission")
}

fn lease() -> Lease {
    Lease::from_millis(LEASE).expect("a lease")
}

/// The book: `jobs` guarded, `ledger` and `vault` closed, `lobby` open; the roles of the Java
/// test.
fn book(founder: &Identity, group: &str) -> RoleBook {
    let role = |say: &str, grants: &[&str]| {
        CustomRole::new(say, grants.iter().map(|g| p(g)).collect()).expect("a role")
    };
    RoleBook::new(
        group,
        1,
        &format!("{}:0:{}", now(), founder.peer_id()),
        Posture::Guarded,
        Vec::new(),
        vec![
            (
                "reporter".to_owned(),
                role("Reads the ledger", &["read ledger"]),
            ),
            (
                "orders".to_owned(),
                role("Drops orders", &["write ledger/Order#v1 own"]),
            ),
            (
                "taker".to_owned(),
                role("Takes from the ledger", &["take ledger any"]),
            ),
            (
                "vault-writer".to_owned(),
                role("Drops into the vault", &["write vault own"]),
            ),
        ],
        vec![
            (
                "jobs".to_owned(),
                SpaceRule::new(Posture::Guarded, None).unwrap(),
            ),
            (
                "ledger".to_owned(),
                SpaceRule::new(Posture::Closed, None).unwrap(),
            ),
            (
                "vault".to_owned(),
                SpaceRule::new(Posture::Closed, None).unwrap(),
            ),
            (
                "lobby".to_owned(),
                SpaceRule::new(Posture::Open, None).unwrap(),
            ),
        ],
        None,
        founder.peer_id(),
        founder.public_raw(),
        None,
    )
    .expect("a valid book")
    .signed(founder)
}

/// A grant of `roles` to `subject` (no roles revokes), at `version`.
fn grant(
    founder: &Identity,
    group: &str,
    subject: &str,
    roles: &[&str],
    version: i64,
) -> RoleGrant {
    let at = now();
    RoleGrant::new(
        group,
        subject,
        roles.iter().map(|r| (*r).to_owned()).collect(),
        1,
        version,
        &format!("{at}:{version}:{}", founder.peer_id()),
        Instant::from_millis(at),
        Instant::from_millis(at + warrants::DEFAULT_GRANT_LIFETIME_MILLIS),
        founder.peer_id(),
        founder.public_raw(),
        None,
    )
    .expect("a valid grant")
    .signed(founder)
}

fn text(value: &str) -> Value {
    let mut map = Map::new();
    map.insert("text", value);
    Value::Map(map)
}

// ------------------------------------------------------------------------------- a tapped link

/// A dialer over `inner` that counts the frames the far end sends whose bytes hold `needle`,
/// as Java's `SimNetwork.tap` does.
#[derive(Debug, Clone)]
struct TapDialer {
    inner: Arc<dyn Dialer>,
    needles: Vec<(Vec<u8>, Arc<AtomicUsize>)>,
}

impl TapDialer {
    fn new(inner: Arc<dyn Dialer>) -> Self {
        Self {
            inner,
            needles: Vec::new(),
        }
    }

    /// Counts the inbound frames holding `needle`.
    fn tap(&mut self, needle: &[u8]) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        self.needles.push((needle.to_vec(), Arc::clone(&count)));
        count
    }
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

impl Dialer for TapDialer {
    fn schemes(&self) -> &[&'static str] {
        self.inner.schemes()
    }

    fn dial<'a>(
        &'a self,
        seed: &'a Seed,
        identity: &'a Identity,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Channel, TransportError>> {
        Box::pin(async move {
            let far = self.inner.dial(seed, identity, timeout).await?;
            let (near, middle) =
                memory::pair(&far.scheme, &far.remote, "tap", far.attested.clone(), None);
            let Channel {
                sender: far_tx,
                receiver: mut far_rx,
                closer: far_closer,
                ..
            } = far;
            let Channel {
                sender: middle_tx,
                receiver: mut middle_rx,
                closer: middle_closer,
                ..
            } = middle;
            let (up_far, up_middle) = (far_closer.clone(), middle_closer.clone());
            tokio::spawn(async move {
                while let Some(frame) = middle_rx.recv().await {
                    if far_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                up_far.close();
                up_middle.close();
            });
            let needles = self.needles.clone();
            tokio::spawn(async move {
                while let Some(frame) = far_rx.recv().await {
                    for (needle, count) in &needles {
                        if holds(&frame, needle) {
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if middle_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                middle_closer.close();
                far_closer.close();
            });
            Ok(near)
        })
    }
}

// ------------------------------------------------------------------------------- the fleet

struct Fleet {
    founder: Identity,
    group: String,
    f: Peer,
    r: Peer,
    n: Peer,
    w: Peer,
    /// Frames into `n` naming the ledger's stream, into `r` the same, and into `w` holding
    /// "secret".
    into_n: Arc<AtomicUsize>,
    into_r: Arc<AtomicUsize>,
    secrets_into_w: Arc<AtomicUsize>,
    /// Drops the ledger rumors `w` sends, while on.
    w_lossy: LossyDialer,
}

impl Fleet {
    async fn close(self) {
        for peer in [self.w, self.n, self.r, self.f] {
            let _ = peer.close().await;
        }
    }

    async fn write_warrant(&self, record: WarrantsRecord) {
        self.f
            .write_warrant(record)
            .await
            .expect("the founder writes the warrant");
    }

    async fn grant(&self, subject: &str, roles: &[&str], version: i64) {
        self.write_warrant(WarrantsRecord::Grant(grant(
            &self.founder,
            &self.group,
            subject,
            roles,
            version,
        )))
        .await;
    }

    /// Waits until the fleet has run `count` more rounds of anti-entropy: the hub's with its
    /// members and the members' own toward the hub.
    async fn rounds(&self, count: u64) {
        let peers = [&self.f, &self.r, &self.n, &self.w].map(Peer::clone);
        let ran = |peers: [Peer; 4]| async move {
            let mut total = 0;
            for peer in &peers {
                let counters = peer.counters().await;
                total += counters.listen.rounds + counters.dial_rounds;
            }
            total
        };
        let start = ran(peers.clone()).await;
        within(PATIENCE, "the fleet's rounds", || {
            let peers = peers.clone();
            async move { ran(peers).await >= start + count }
        })
        .await;
    }
}

async fn start_member(network: &MemoryNetwork, document: &[u8], dialer: Arc<dyn Dialer>) -> Peer {
    let mut config = PeerConfig::new(
        Identity::generate().expect("identity"),
        GroupSpec::FoundingDocument(document.to_vec()),
    );
    config.seeds = vec![ADDRESS.parse().expect("seed")];
    config.dialers = vec![dialer];
    let clock: SharedClock = Arc::new(SystemClock);
    config.clock = clock;
    config.reconnect_interval = Duration::from_millis(50);
    config.dial_timeout = Duration::from_secs(1);
    config.listen.anti_entropy_period = Some(PERIOD);
    config.warrants = Some(WarrantsConfig::new());
    let _ = network;
    Peer::start(config).await.expect("the member starts")
}

/// Whether `peer` counts the book and every grant to `subjects`.
async fn counts(peer: &Peer, subjects: Vec<String>) -> bool {
    peer.warrants(move |index, now| {
        index.book_version(now) == 1 && subjects.iter().all(|s| index.grant(s, now).is_some())
    })
    .await
        == Some(true)
}

async fn fleet() -> Fleet {
    let network = MemoryNetwork::new();
    let founder = Identity::generate().expect("identity");
    let document = group::found(
        &founder,
        &Charter::new("secrecy", MembershipPolicy::Open),
        now(),
    )
    .expect("a signed founding");
    let group_id = group::founding_group_id(&document).expect("it verifies");
    let mut config = PeerConfig::new(
        founder.clone(),
        GroupSpec::FoundingDocument(document.clone()),
    )
    .listen_on(ListenerSpec::bound(Arc::new(network.listen(ADDRESS))));
    config.clock = Arc::new(SystemClock);
    config.listen.anti_entropy_period = Some(PERIOD);
    config.warrants = Some(WarrantsConfig::new());
    let f = Peer::start(config).await.expect("the hub starts");

    let plain: Arc<dyn Dialer> = Arc::new(network.dialer());
    let mut r_tap = TapDialer::new(Arc::clone(&plain));
    let into_r = r_tap.tap(LEDGER_STREAM);
    let mut n_tap = TapDialer::new(Arc::clone(&plain));
    let into_n = n_tap.tap(LEDGER_STREAM);
    let w_lossy = LossyDialer::outbound(Arc::clone(&plain), "space:ledger");
    let mut w_tap = TapDialer::new(Arc::new(w_lossy.clone()));
    let secrets_into_w = w_tap.tap(b"secret");
    let r = start_member(&network, &document, Arc::new(r_tap)).await;
    let n = start_member(&network, &document, Arc::new(n_tap)).await;
    let w = start_member(&network, &document, Arc::new(w_tap)).await;
    // D27: before the book every member attaches its spaces and is served nothing of them.
    for peer in [&r, &n, &w] {
        for space in ["ledger", "jobs", "lobby"] {
            peer.pull_space(space)
                .await
                .expect("attached before the book");
        }
    }
    let hub = f.clone();
    let ids: Vec<String> = [&r, &n, &w]
        .iter()
        .map(|p| p.peer_id().to_owned())
        .collect();
    eventually("the hub admits every member", || {
        let hub = hub.clone();
        let ids = ids.clone();
        async move {
            let linked = hub.linked_members().await;
            ids.iter().all(|id| linked.contains(id))
        }
    })
    .await;
    let fleet = Fleet {
        founder: founder.clone(),
        group: group_id.clone(),
        f,
        r,
        n,
        w,
        into_n,
        into_r,
        secrets_into_w,
        w_lossy,
    };
    fleet
        .write_warrant(WarrantsRecord::Book(book(&founder, &group_id)))
        .await;
    fleet
        .grant(&warrants::peer_subject(fleet.r.peer_id()), &["reporter"], 1)
        .await;
    fleet
        .grant(&warrants::peer_subject(fleet.w.peer_id()), &["orders"], 1)
        .await;
    let subjects = vec![
        warrants::peer_subject(fleet.r.peer_id()),
        warrants::peer_subject(fleet.w.peer_id()),
    ];
    for peer in [&fleet.f, &fleet.r, &fleet.n, &fleet.w] {
        let peer = peer.clone();
        let subjects = subjects.clone();
        eventually("the book and both grants reach every member", || {
            let peer = peer.clone();
            let subjects = subjects.clone();
            async move { counts(&peer, subjects).await }
        })
        .await;
    }
    fleet
}

/// The entries a peer's replica holds in a space, whether or not its agents may read them.
async fn count(peer: &Peer, space: &str) -> usize {
    peer.space_states(space).await.len()
}

async fn wait_count(what: &str, peer: &Peer, space: &'static str, expected: usize) {
    let peer = peer.clone();
    within(PATIENCE, what, || {
        let peer = peer.clone();
        async move { count(&peer, space).await == expected }
    })
    .await;
}

async fn peer_reads(peer: &Peer, of: &str, space: &'static str) -> bool {
    let of = of.to_owned();
    peer.warrants(move |index, now| index.peer_reads(&of, space, now))
        .await
        == Some(true)
}

async fn withheld_total(peer: &Peer) -> u64 {
    peer.counters().await.secrecy.withheld.values().sum()
}

async fn serving(peer: &Peer, space: &str, of: &str) -> Serving {
    peer.serving_to(space, of).await.expect("the peer is open")
}

fn is_read_refusal(error: &SpaceError, space: &str) -> bool {
    matches!(
        error,
        SpaceError::Peer(PeerError::NotAdmitted { operation, space: s, .. })
            if operation == "read" && s == space
    )
}

// ------------------------------------------------------------------------------- the scenarios

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_gets_a_closed_space_and_a_non_reader_gets_nothing_by_any_path() {
    let fleet = fleet().await;
    let ledger = fleet.f.space("ledger");
    for i in 0..5 {
        ledger
            .write_value(LINE, text(&format!("secret-{i}")), lease(), Map::new())
            .await
            .expect("the founder writes the ledger");
    }
    fleet
        .f
        .space("jobs")
        .write_value(JOB, text("job"), lease(), Map::new())
        .await
        .unwrap();
    fleet
        .f
        .space("lobby")
        .write_value(JOB, text("hello"), lease(), Map::new())
        .await
        .unwrap();
    wait_count("the reader gets every entry", &fleet.r, "ledger", 5).await;
    wait_count(
        "the guarded space reaches the plain member",
        &fleet.n,
        "jobs",
        1,
    )
    .await;
    wait_count(
        "the open space reaches the plain member",
        &fleet.n,
        "lobby",
        1,
    )
    .await;
    fleet.rounds(20).await; // rounds of anti-entropy, probes and the members' own rounds
    assert_eq!(
        count(&fleet.n, "ledger").await,
        0,
        "PREVENTED: the plain member holds none of the closed space"
    );
    assert!(
        fleet.into_r.load(Ordering::SeqCst) > 0,
        "the tap sees the stream on the reader's link"
    );
    assert_eq!(
        fleet.into_n.load(Ordering::SeqCst),
        0,
        "no frame into the plain member names the closed stream, by any path"
    );
    let (r, n) = (fleet.r.peer_id().to_owned(), fleet.n.peer_id().to_owned());
    assert_eq!(serving(&fleet.f, "ledger", &n).await, Serving::None);
    assert_eq!(
        serving(&fleet.n, "ledger", fleet.f.peer_id()).await,
        Serving::None,
        "left out both ways"
    );
    assert_eq!(serving(&fleet.f, "ledger", &r).await, Serving::Full);
    assert_eq!(serving(&fleet.f, "jobs", &n).await, Serving::Full);
    let counters = fleet.f.counters().await.secrecy;
    assert!(
        counters.pushes_skipped > 0,
        "the hub left the member out of every push"
    );
    assert_eq!(counters.withheld.len(), warrants::WITHHELD_KINDS.len());
    assert_eq!(
        withheld_total(&fleet.f).await,
        0,
        "an honest member never asks for what it may not read"
    );
    assert_eq!(fleet.n.counters().await.unopened_space_items, 0);
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_loses_read_stops_receiving_at_once_and_keeps_what_it_held() {
    let fleet = fleet().await;
    let ledger = fleet.f.space("ledger");
    for i in 0..3 {
        ledger
            .write_value(LINE, text(&format!("before-{i}")), lease(), Map::new())
            .await
            .unwrap();
    }
    wait_count("the reader gets what was written", &fleet.r, "ledger", 3).await;
    let r = fleet.r.peer_id().to_owned();
    fleet.grant(&warrants::peer_subject(&r), &[], 2).await; // no roles: revoked
    for peer in [&fleet.f, &fleet.r] {
        let peer = peer.clone();
        let r = r.clone();
        within(PATIENCE, "the revocation counts", || {
            let peer = peer.clone();
            let r = r.clone();
            async move { !peer_reads(&peer, &r, "ledger").await }
        })
        .await;
    }
    for i in 0..3 {
        ledger
            .write_value(LINE, text(&format!("after-{i}")), lease(), Map::new())
            .await
            .unwrap();
    }
    fleet.rounds(20).await;
    assert_eq!(
        count(&fleet.r, "ledger").await,
        3,
        "T15: what it read stays; nothing written after the revocation arrives"
    );
    let refused = fleet
        .r
        .space("ledger")
        .read_all(&Template::new(LINE), 100)
        .await
        .expect_err("D29h: its agent, without read now, reads none of it");
    assert!(is_read_refusal(&refused, "ledger"), "{refused}");
    assert_eq!(serving(&fleet.f, "ledger", &r).await, Serving::None);
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_that_arrives_starts_the_flow() {
    let fleet = fleet().await;
    let ledger = fleet.f.space("ledger");
    for i in 0..4 {
        ledger
            .write_value(LINE, text(&format!("held-{i}")), lease(), Map::new())
            .await
            .unwrap();
    }
    wait_count("the reader holds them", &fleet.r, "ledger", 4).await;
    fleet.rounds(5).await;
    assert_eq!(count(&fleet.n, "ledger").await, 0);
    let n = fleet.n.peer_id().to_owned();
    fleet
        .grant(&warrants::peer_subject(&n), &["reporter"], 1)
        .await;
    for peer in [&fleet.f, &fleet.n] {
        let peer = peer.clone();
        let n = n.clone();
        eventually("the grant counts at the holder and the member", || {
            let peer = peer.clone();
            let n = n.clone();
            async move { peer_reads(&peer, &n, "ledger").await }
        })
        .await;
    }
    let counted = std::time::Instant::now();
    wait_count("the grant starts the flow", &fleet.n, "ledger", 4).await;
    eprintln!(
        "read-grant-flow: {} ms from the grant counting to the space arriving",
        counted.elapsed().as_millis()
    );
    assert_eq!(serving(&fleet.f, "ledger", &n).await, Serving::Full);
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_take_only_peer_is_served_and_takes_while_a_write_only_peer_stays_a_drop_box() {
    let fleet = fleet().await;
    let n = fleet.n.peer_id().to_owned();
    fleet
        .grant(&warrants::peer_subject(&n), &["taker"], 1)
        .await;
    for peer in [&fleet.f, &fleet.n] {
        let peer = peer.clone();
        let n = n.clone();
        eventually("D29g: take implies serving", || {
            let peer = peer.clone();
            let n = n.clone();
            async move { peer_reads(&peer, &n, "ledger").await }
        })
        .await;
    }
    let ledger = fleet.f.space("ledger");
    for i in 0..3 {
        ledger
            .write_value(LINE, text(&format!("job-{i}")), lease(), Map::new())
            .await
            .unwrap();
    }
    wait_count("the taker is served", &fleet.n, "ledger", 3).await;
    assert_eq!(serving(&fleet.f, "ledger", &n).await, Serving::Full);
    let space = fleet.n.space("ledger");
    let seen = space
        .read_all(&Template::new(LINE), 10)
        .await
        .expect("D29g per agent: the taker sees what it may take");
    assert_eq!(seen.len(), 3);
    let taken = space
        .take(&Template::new(LINE), lease(), Duration::from_secs(5))
        .await
        .expect("the take runs");
    assert!(taken.is_some(), "and takes it");
    assert!(
        fleet.w.is_drop_box("ledger").await.unwrap(),
        "a write-only peer is still a drop box"
    );
    assert_eq!(
        serving(&fleet.f, "ledger", fleet.w.peer_id()).await,
        Serving::Collect
    );
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_box_writer_s_entries_land_at_readers_and_it_gets_nothing_back() {
    let fleet = fleet().await;
    fleet
        .f
        .space("ledger")
        .write_value(LINE, text("secret"), lease(), Map::new())
        .await
        .unwrap();
    wait_count("the reader holds the secret", &fleet.r, "ledger", 1).await;
    let (f, w) = (fleet.f.peer_id().to_owned(), fleet.w.peer_id().to_owned());
    assert!(fleet.w.is_drop_box("ledger").await.unwrap());
    assert_eq!(serving(&fleet.f, "ledger", &w).await, Serving::Collect);
    assert_eq!(serving(&fleet.w, "ledger", &f).await, Serving::Deliver);

    // The first order rides the push; the second's push is lost, so only a reader's pull
    // brings it.
    let drop_box = fleet.w.space("ledger");
    drop_box
        .write_value(ORDER, text("o-1"), lease(), Map::new())
        .await
        .expect("the drop box writes its order");
    fleet.w_lossy.set_dropping(true);
    drop_box
        .write_value(ORDER, text("o-2"), lease(), Map::new())
        .await
        .expect("the drop box writes its order");
    let lost = fleet.w_lossy.clone();
    eventually("the second order's push is lost", || {
        let lost = lost.clone();
        async move { lost.dropped() >= 1 }
    })
    .await;
    fleet.w_lossy.set_dropping(false);
    for reader in [&fleet.f, &fleet.r] {
        let reader = reader.clone();
        within(PATIENCE, "both orders land at both readers", || {
            let reader = reader.clone();
            async move {
                reader
                    .space("ledger")
                    .read_all(&Template::new(ORDER), 10)
                    .await
                    .is_ok_and(|orders| orders.len() == 2)
            }
        })
        .await;
    }
    assert!(
        fleet.w.counters().await.secrecy.drop_box_answers > 0,
        "the lost order came by a reader's pull"
    );
    fleet.rounds(15).await;
    assert_eq!(
        count(&fleet.w, "ledger").await,
        2,
        "PREVENTED: the drop box holds its own two orders and no reader's entry"
    );
    assert_eq!(
        fleet.secrets_into_w.load(Ordering::SeqCst),
        0,
        "no frame into the drop box carries another's entry"
    );
    // Acknowledged, the drop box offers nothing more: quiet rounds move no delta either way.
    let answers = fleet.w.counters().await.secrecy.drop_box_answers;
    fleet.rounds(20).await;
    assert_eq!(
        fleet.w.counters().await.secrecy.drop_box_answers,
        answers,
        "nobody re-offers the stream every round"
    );
    assert_eq!(withheld_total(&fleet.f).await, 0);
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_box_learns_only_that_its_entry_arrived_not_what_became_of_it() {
    let fleet = fleet().await;
    let w = fleet.w.peer_id().to_owned();
    fleet
        .w
        .space("ledger")
        .write_value(ORDER, text("o-1"), lease(), Map::new())
        .await
        .unwrap();
    let hub = fleet.f.clone();
    eventually("the order lands at the hub", || {
        let hub = hub.clone();
        async move {
            hub.space("ledger")
                .read_all(&Template::new(ORDER), 10)
                .await
                .is_ok_and(|orders| orders.len() == 1)
        }
    })
    .await;
    fleet.rounds(10).await; // acknowledged
    let before = fleet.f.acknowledgements_for("ledger", &w).await.unwrap();
    let answers = fleet.w.counters().await.secrecy.drop_box_answers;
    let taken = fleet
        .f
        .space("ledger")
        .take(&Template::new(ORDER), lease(), Duration::from_secs(5))
        .await
        .unwrap()
        .expect("the reader takes the order");
    taken
        .complete(None, lease(), Map::new())
        .await
        .expect("and completes it");
    fleet.rounds(20).await;
    assert!(
        fleet
            .f
            .space("ledger")
            .read_all(&Template::new(ORDER), 10)
            .await
            .unwrap()
            .is_empty(),
        "the reader completed it"
    );
    let after = fleet.f.acknowledgements_for("ledger", &w).await.unwrap();
    assert_eq!(
        after, before,
        "D29i: the acknowledgement names the state the writer wrote, before and after the take"
    );
    assert!(
        before.starts_with(b"e:"),
        "{}",
        String::from_utf8_lossy(&before)
    );
    assert_eq!(
        fleet.w.counters().await.secrecy.drop_box_answers,
        answers,
        "the writer sends nothing again: quiet"
    );
    assert_eq!(
        count(&fleet.w, "ledger").await,
        1,
        "the writer's own copy is untouched"
    );
    let own = fleet
        .w
        .space("ledger")
        .read_all(&Template::new(ORDER), 10)
        .await
        .expect("D44: the writer reads its own entry");
    assert_eq!(
        own.iter().map(|e| e.payload().clone()).collect::<Vec<_>>(),
        vec![text("o-1")],
        "D44: the writer reads its own entry as it wrote it, though the reader took and completed it"
    );
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_only_agent_reads_back_exactly_its_own_entries() {
    let fleet = fleet().await;
    let analyst = fleet
        .n
        .agent_identity("analyst", "PT24H")
        .await
        .expect("an agent");
    let clerk = fleet
        .n
        .agent_identity("clerk", "PT24H")
        .await
        .expect("an agent");
    fleet
        .grant(
            &warrants::agent_subject(analyst.agent_id()),
            &["reporter"],
            1,
        )
        .await;
    fleet
        .grant(&warrants::agent_subject(clerk.agent_id()), &["orders"], 1)
        .await;
    let n = fleet.n.peer_id().to_owned();
    for peer in [&fleet.f, &fleet.n] {
        let peer = peer.clone();
        let n = n.clone();
        eventually("D29a: an agent's read makes its peer a reader", || {
            let peer = peer.clone();
            let n = n.clone();
            async move { peer_reads(&peer, &n, "ledger").await }
        })
        .await;
    }
    let clerk_subject = warrants::agent_subject(clerk.agent_id());
    let member = fleet.n.clone();
    eventually("the clerk's grant counts at the member", || {
        let member = member.clone();
        let subject = clerk_subject.clone();
        async move { counts(&member, vec![subject]).await }
    })
    .await;
    let reader = fleet.n.space("ledger").as_agent(analyst);
    let writer = fleet.n.space("ledger").as_agent(clerk);
    let orders = Template::new(ORDER);
    let refused = writer
        .read_all(&orders, 10)
        .await
        .expect_err("D29h: no read and nothing of its own: refused");
    assert!(is_read_refusal(&refused, "ledger"), "{refused}");
    let mut heard = writer.watch(&orders).await.expect("a watch");
    fleet
        .f
        .space("ledger")
        .write_value(ORDER, text("the-founders"), lease(), Map::new())
        .await
        .unwrap();
    let mine = writer
        .write_value(ORDER, text("the-clerks"), lease(), Map::new())
        .await
        .expect("the clerk writes its order");
    wait_count("both orders reach the member", &fleet.n, "ledger", 2).await;
    wait_count("both orders reach the hub", &fleet.f, "ledger", 2).await;
    assert_eq!(
        reader.read_all(&orders, 10).await.unwrap().len(),
        2,
        "the reader reads both"
    );
    let own = writer
        .read_all(&orders, 10)
        .await
        .expect("D44: the writer reads");
    assert_eq!(
        own.iter().map(|e| e.payload().clone()).collect::<Vec<_>>(),
        vec![text("the-clerks")],
        "D44: the writer reads exactly its own entry"
    );
    let founders = orders
        .clone()
        .where_("text", Matcher::Eq(Value::from("the-founders")));
    assert!(
        writer
            .read(&founders, Duration::ZERO)
            .await
            .unwrap()
            .is_none(),
        "and never another's"
    );
    let event = tokio::time::timeout(PATIENCE, heard.next())
        .await
        .expect("the writer hears its own entry")
        .expect("an event");
    assert_eq!(event.kind, EventKind::Written);
    assert!(heard.try_next().is_none(), "it hears its own entry only");

    let clerks = orders
        .clone()
        .where_("text", Matcher::Eq(Value::from("the-clerks")));
    let taken = fleet
        .f
        .space("ledger")
        .take(&clerks, lease(), Duration::from_secs(5))
        .await
        .unwrap()
        .expect("the hub takes the clerk's order");
    assert_eq!(taken.entry_id(), &mine);
    let watched = reader.clone();
    within(PATIENCE, "the take reaches the member", || {
        let reader = watched.clone();
        let orders = Template::new(ORDER);
        async move { reader.read_all(&orders, 10).await.is_ok_and(|all| all.len() == 1) }
    })
    .await;
    assert!(
        writer.read_all(&orders, 10).await.unwrap().is_empty(),
        "D44: the writer sees its entry as its replica holds it, taken here, and nothing of another's"
    );
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_read_or_write_cannot_attach_a_closed_space_and_a_writer_attaches_a_drop_box()
 {
    let fleet = fleet().await;
    let refused = fleet
        .n
        .pull_space("vault")
        .await
        .expect_err("AZ-E-04: no replica of a closed space it neither reads nor writes");
    match &refused {
        PeerError::NotAdmitted {
            operation, explain, ..
        } => {
            assert_eq!(operation, "attach");
            assert!(
                explain.contains("cannot attach the closed space 'vault'"),
                "{explain}"
            );
            assert!(explain.contains("AZ-E-04"), "{explain}");
        }
        other => panic!("not an attach refusal: {other}"),
    }
    let counted = fleet
        .n
        .warrants(|index, _| {
            index
                .refusals()
                .counts()
                .get(&("vault".to_owned(), "read".to_owned(), "no-read".to_owned()))
                .copied()
        })
        .await
        .flatten();
    assert_eq!(counted, Some(1));
    let n = fleet.n.peer_id().to_owned();
    fleet
        .grant(&warrants::peer_subject(&n), &["vault-writer"], 1)
        .await;
    let member = fleet.n.clone();
    let id = n.clone();
    eventually("the member counts its write", || {
        let member = member.clone();
        let id = id.clone();
        async move {
            member
                .warrants(move |index, now| index.peer_writes(&id, "vault", now))
                .await
                == Some(true)
        }
    })
    .await;
    fleet
        .n
        .pull_space("vault")
        .await
        .expect("a writer without read attaches a drop box");
    assert!(fleet.n.is_drop_box("vault").await.unwrap());
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_a_closed_space_references_is_served_only_to_its_readers() {
    let fleet = fleet().await;
    let big = "x".repeat(agentspaces::wire::limits::INLINE_PAYLOAD_LIMIT + 1024);
    let id = fleet
        .f
        .space("ledger")
        .write_value(LINE, text(&big), lease(), Map::new())
        .await
        .unwrap();
    let reader = fleet.r.clone();
    eventually("the reader fetches the block", || {
        let reader = reader.clone();
        async move {
            reader
                .space("ledger")
                .read_all(&Template::new(LINE), 10)
                .await
                .is_ok_and(|lines| lines.len() == 1)
        }
    })
    .await;
    let cid = fleet
        .f
        .own_payload_block("ledger", id.as_str())
        .await
        .expect("the entry's payload is a block");
    fleet
        .n
        .fetch_block(&cid, Some(fleet.f.peer_id()))
        .await
        .expect("the want goes out");
    let hub = fleet.f.clone();
    eventually("the want is withheld and counted", || {
        let hub = hub.clone();
        async move {
            hub.counters()
                .await
                .secrecy
                .withheld
                .get("payload")
                .copied()
                .unwrap_or_default()
                > 0
        }
    })
    .await;
    fleet.rounds(3).await;
    assert!(fleet.n.block(&cid).await.is_none(), "PREVENTED");
    assert!(fleet.f.serves_payload(fleet.r.peer_id(), &cid).await);
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_one_peer_an_agent_with_read_reads_and_one_without_is_refused_and_hears_nothing() {
    let fleet = fleet().await;
    let analyst = fleet
        .n
        .agent_identity("analyst", "PT24H")
        .await
        .expect("an agent");
    let helper = fleet
        .n
        .agent_identity("helper", "PT24H")
        .await
        .expect("an agent");
    fleet
        .grant(
            &warrants::agent_subject(analyst.agent_id()),
            &["reporter"],
            1,
        )
        .await;
    let n = fleet.n.peer_id().to_owned();
    for peer in [&fleet.f, &fleet.n] {
        let peer = peer.clone();
        let n = n.clone();
        eventually("D29a: an agent's read makes its peer a reader", || {
            let peer = peer.clone();
            let n = n.clone();
            async move { peer_reads(&peer, &n, "ledger").await }
        })
        .await;
    }
    let a = fleet.n.space("ledger").as_agent(analyst);
    let b = fleet.n.space("ledger").as_agent(helper.clone());
    let mut heard_by_a = a.watch(&Template::new(LINE)).await.expect("a watch");
    let mut heard_by_b = b.watch(&Template::new(LINE)).await.expect("a watch");
    fleet
        .f
        .space("ledger")
        .write_value(LINE, text("for-the-analyst"), lease(), Map::new())
        .await
        .unwrap();
    wait_count("the entry reaches the member", &fleet.n, "ledger", 1).await;
    let read = a
        .read_all(&Template::new(LINE), 10)
        .await
        .expect("the reader reads");
    assert_eq!(read.len(), 1);
    let refusals = || async {
        fleet
            .n
            .warrants(|index, _| index.refusals().of_reason("no-grant"))
            .await
            .unwrap_or_default()
    };
    let before = refusals().await;
    let refused = b
        .read_all(&Template::new(LINE), 10)
        .await
        .expect_err("the other agent may read nothing there");
    assert!(is_read_refusal(&refused, "ledger"), "{refused}");
    let message = refused.to_string();
    assert!(
        message.contains("is not admitted to read on space 'ledger'"),
        "{message}"
    );
    assert!(message.contains("read ledger any needs"), "{message}");
    let refused = b
        .read(&Template::new(LINE), Duration::ZERO)
        .await
        .expect_err("a read too");
    assert!(is_read_refusal(&refused, "ledger"), "{refused}");
    assert_eq!(
        refusals().await,
        before + 2,
        "each refusal is counted, as a write's is"
    );
    let event = tokio::time::timeout(PATIENCE, heard_by_a.next())
        .await
        .expect("the reader hears the entry")
        .expect("an event");
    assert_eq!(event.kind, EventKind::Written);
    assert!(heard_by_b.try_next().is_none(), "and only the reader");
    // Guarded and open spaces read as before for every agent.
    fleet
        .f
        .space("jobs")
        .write_value(JOB, text("job"), lease(), Map::new())
        .await
        .unwrap();
    let jobs = fleet.n.space("jobs").as_agent(helper);
    let found = jobs
        .read(&Template::new(JOB), PATIENCE)
        .await
        .expect("a guarded space reads as before");
    assert!(found.is_some());
    fleet.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_group_is_gated_nowhere() {
    let network = MemoryNetwork::new();
    let founder = Identity::generate().unwrap();
    let document = group::found(
        &founder,
        &Charter::new("legacy", MembershipPolicy::Open),
        now(),
    )
    .expect("a signed founding");
    let mut config = PeerConfig::new(founder, GroupSpec::FoundingDocument(document.clone()))
        .listen_on(ListenerSpec::bound(Arc::new(network.listen(ADDRESS))));
    config.listen.anti_entropy_period = Some(PERIOD);
    let hub = Peer::start(config).await.expect("the hub starts");
    let mut config = PeerConfig::new(
        Identity::generate().unwrap(),
        GroupSpec::FoundingDocument(document),
    );
    config.seeds = vec![ADDRESS.parse().unwrap()];
    config.dialers = vec![Arc::new(network.dialer())];
    config.reconnect_interval = Duration::from_millis(50);
    let member = Peer::start(config).await.expect("the member starts");
    member.pull_space("ledger").await.unwrap();
    member
        .space("ledger")
        .write_value(LINE, text("legacy"), lease(), Map::new())
        .await
        .unwrap();
    hub.pull_space("ledger").await.unwrap();
    wait_count("the hub holds the member's entry", &hub, "ledger", 1).await;
    assert_eq!(
        serving(&hub, "ledger", member.peer_id()).await,
        Serving::Full
    );
    assert!(!member.is_drop_box("ledger").await.unwrap());
    let counters = hub.counters().await.secrecy;
    assert!(counters.withheld.values().all(|count| *count == 0));
    assert_eq!(counters.pushes_skipped, 0);
    assert!(counters.unroutable_by_stream.is_empty());
    assert_eq!(counters.drop_box_answers, 0);
    assert!(
        hub.warrants(|_, _| ()).await.is_none(),
        "no warrants at all"
    );
    for peer in [member, hub] {
        let _ = peer.close().await;
    }
}
