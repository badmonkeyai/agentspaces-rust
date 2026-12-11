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

//! A warranted group of Rust peers over the in-memory network (SPEC §7.5a; srad/authorization.md
//! AZ-G-07, AZ-J-08): the founder's hub writes the role book; an honest member advertises
//! `wire.authz=1`, carries its launcher's grant under `aspace:roles`, and is refused locally a
//! write into a `closed` space; a spoiler that skips its own check writes there anyway and no
//! honest replica holds it (PREVENTED), while its write to a `guarded` space lands; a write
//! made before the book reached the hub is refused there as `no-book` (D27); and a candidate
//! without `wire.authz=1` is not admitted.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use agentspaces::clock::{Clock, SharedClock, SystemClock};
use agentspaces::group::{self, Charter, GroupSpec, MembershipPolicy};
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig, PeerError, WarrantsConfig};
use agentspaces::transport::memory::MemoryNetwork;
use agentspaces::wire::cbor::{Map, Value};
use agentspaces::wire::identity::Identity;
use agentspaces::wire::social;
use agentspaces::wire::warrants::{
    self, CustomRole, Instant, Permission, Posture, RoleBook, RoleGrant, SpaceRule, WarrantsRecord,
};
use support::eventually;

const ADDRESS: &str = "127.0.0.1:7931";
const JOB: &str = "com.acme.Job#v1";
const LEDGER: &str = "com.acme.LedgerLine#v1";
const LEASE: i64 = 600_000;

fn system() -> SharedClock {
    Arc::new(SystemClock)
}

fn now() -> i64 {
    SystemClock.now_ms()
}

fn p(text: &str) -> Permission {
    Permission::parse(text).expect("a permission")
}

/// The founder's book: `jobs` guarded, `ledger` closed; role `worker` takes any job.
fn book(founder: &Identity, group: &str) -> RoleBook {
    RoleBook::new(
        group,
        1,
        &format!("{}:0:{}", now(), founder.peer_id()),
        Posture::Guarded,
        Vec::new(),
        vec![(
            "worker".to_owned(),
            CustomRole::new("Takes jobs", vec![p("take jobs any")]).expect("a role"),
        )],
        vec![
            (
                "jobs".to_owned(),
                SpaceRule::new(Posture::Guarded, None).unwrap(),
            ),
            (
                "ledger".to_owned(),
                SpaceRule::new(Posture::Closed, None).unwrap(),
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

fn grant(founder: &Identity, group: &str, subject: &str, roles: &[&str]) -> RoleGrant {
    let at = now();
    RoleGrant::new(
        group,
        subject,
        roles.iter().map(|r| (*r).to_owned()).collect(),
        1,
        1,
        &format!("{at}:0:{}", founder.peer_id()),
        Instant::from_millis(at),
        Instant::from_millis(at + warrants::DEFAULT_GRANT_LIFETIME_MILLIS),
        founder.peer_id(),
        founder.public_raw(),
        None,
    )
    .expect("a valid grant")
    .signed(founder)
}

async fn hub(network: &MemoryNetwork, founder: Identity, document: Vec<u8>) -> Peer {
    let mut config = PeerConfig::new(founder, GroupSpec::FoundingDocument(document))
        .listen_on(ListenerSpec::bound(Arc::new(network.listen(ADDRESS))));
    config.clock = system();
    config.listen.anti_entropy_period = Some(Duration::from_millis(200));
    config.warrants = Some(WarrantsConfig::new());
    Peer::start(config).await.expect("the hub starts")
}

async fn member(
    network: &MemoryNetwork,
    document: &[u8],
    identity: Identity,
    tune: impl FnOnce(&mut PeerConfig),
) -> Peer {
    let mut config = PeerConfig::new(identity, GroupSpec::FoundingDocument(document.to_vec()));
    config.seeds = vec![ADDRESS.parse().expect("seed")];
    config.dialers = vec![Arc::new(network.dialer())];
    config.clock = system();
    config.reconnect_interval = Duration::from_millis(50);
    config.dial_timeout = Duration::from_secs(1);
    tune(&mut config);
    Peer::start(config).await.expect("the member starts")
}

/// The entry ids a peer holds in a space.
async fn held(peer: &Peer, space: &str) -> Vec<String> {
    peer.space_states(space)
        .await
        .iter()
        .filter_map(|state| state.get("record"))
        .filter_map(|record| record.get("entryId"))
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

async fn holds(peer: &Peer, space: &str, entry_id: &str) -> bool {
    held(peer, space).await.iter().any(|id| id == entry_id)
}

async fn refusals(peer: &Peer, reason: &'static str) -> u64 {
    peer.warrants(move |index, _| index.refusals().of_reason(reason))
        .await
        .unwrap_or_default()
}

fn line(text: &str) -> Value {
    let mut map = Map::new();
    map.insert("text", text);
    Value::Map(map)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warranted_group_refuses_a_forbidden_write_locally_and_at_every_honest_replica() {
    let network = MemoryNetwork::new();
    let founder = Identity::generate().expect("identity");
    let document = group::found(
        &founder,
        &Charter::new("crew", MembershipPolicy::Open),
        now(),
    )
    .expect("a signed founding");
    let group_id = group::founding_group_id(&document).expect("it verifies");
    let hub = hub(&network, founder.clone(), document.clone()).await;

    // A spoiler: a member that advertises the capability but runs no judge of its own, as a
    // patched peer would, so its replica holds whatever it writes.
    let spoiler = member(
        &network,
        &document,
        Identity::generate().unwrap(),
        |config| {
            config
                .resource_hints
                .insert(warrants::AUTHZ_HINT, warrants::AUTHZ_HINT_VALUE);
        },
    )
    .await;
    let spoiler_id = spoiler.peer_id().to_owned();
    let linked = hub.clone();
    eventually("the hub admits the spoiler", || {
        let hub = linked.clone();
        let id = spoiler_id.clone();
        async move { hub.linked_members().await.contains(&id) }
    })
    .await;

    // D27: before the book, the hub holds every space closed: a member's write is refused there.
    let early = spoiler
        .write_entry("jobs", JOB, line("early"), LEASE, Map::new(), None)
        .await
        .expect("the spoiler's own replica takes anything");
    let probe = hub.clone();
    eventually("the hub refuses the write made before its book", || {
        let hub = probe.clone();
        async move { refusals(&hub, "no-book").await >= 1 }
    })
    .await;
    assert!(!holds(&hub, "jobs", &early).await);

    // The founder writes the book; every replica counts it.
    hub.write_warrant(WarrantsRecord::Book(book(&founder, &group_id)))
        .await
        .expect("the founder writes the book");
    assert_eq!(
        hub.warrants(|index, now| index.book_version(now)).await,
        Some(1)
    );

    // An honest member, launched with a grant of `worker` for its peer.
    let honest_identity = Identity::generate().unwrap();
    let worker = grant(
        &founder,
        &group_id,
        &warrants::peer_subject(honest_identity.peer_id()),
        &["worker"],
    );
    let honest = member(&network, &document, honest_identity.clone(), |config| {
        let mut warranted = WarrantsConfig::new();
        warranted.grants = vec![worker];
        config.warrants = Some(warranted);
    })
    .await;
    let reader = honest.clone();
    eventually("the member counts the book", || {
        let honest = reader.clone();
        async move { honest.warrants(|index, now| index.book_version(now)).await == Some(1) }
    })
    .await;
    let ad = honest.signed_self_ad().await.expect("its advertisement");
    let ad = agentspaces::wire::ads::verify_signed_peer_ad(&ad)
        .expect("verifies")
        .0;
    let hints = ad
        .get("resourceHints")
        .and_then(Value::as_map)
        .expect("hints");
    assert_eq!(
        hints.get(warrants::AUTHZ_HINT).and_then(Value::as_str),
        Some(warrants::AUTHZ_HINT_VALUE)
    );
    assert!(
        hints.get(warrants::ROLES_HINT).is_some(),
        "it carries its grant"
    );

    // The hub reads the member's grant from its hint.
    let honest_agent = honest_identity.agent(agentspaces::peer::DEFAULT_AGENT_NAME);
    let judge = hub.clone();
    let agent = honest_agent.clone();
    eventually("the hub counts the hinted grant", || {
        let hub = judge.clone();
        let agent = agent.clone();
        async move {
            hub.warrants(move |index, now| index.roles(&agent, now).contains("worker"))
                .await
                == Some(true)
        }
    })
    .await;

    // The honest member's write into the closed ledger fails locally, naming the permission.
    let refused = honest
        .write_entry("ledger", LEDGER, line("honest"), LEASE, Map::new(), None)
        .await
        .expect_err("a closed space refuses a member's write");
    match &refused {
        PeerError::NotAdmitted {
            operation,
            space,
            explain,
            ..
        } => {
            assert_eq!(operation, "write");
            assert_eq!(space, "ledger");
            assert!(
                explain.starts_with(
                    "write ledger/LedgerLine#v1 own needs role officer; posture closed"
                ),
                "{explain}"
            );
        }
        other => panic!("not a warrants refusal: {other}"),
    }
    assert!(
        held(&honest, "ledger").await.is_empty(),
        "nothing was written"
    );
    let job = honest
        .write_entry("jobs", JOB, line("honest job"), LEASE, Map::new(), None)
        .await
        .expect("a member writes its own job into a guarded space");

    // The spoiler writes into the ledger anyway, and a job of its own.
    let before = refusals(&hub, "no-grant").await;
    let forged = spoiler
        .write_entry("ledger", LEDGER, line("forged"), LEASE, Map::new(), None)
        .await
        .expect("the spoiler's own replica takes anything");
    let allowed = spoiler
        .write_entry("jobs", JOB, line("spoiler job"), LEASE, Map::new(), None)
        .await
        .unwrap();
    let watch = hub.clone();
    eventually("the hub refuses the forbidden write", || {
        let hub = watch.clone();
        async move { refusals(&hub, "no-grant").await > before }
    })
    .await;
    let probe = hub.clone();
    let (job_id, allowed_id) = (job.clone(), allowed.clone());
    eventually("the hub holds both permitted jobs", || {
        let hub = probe.clone();
        let (job, allowed) = (job_id.clone(), allowed_id.clone());
        async move { holds(&hub, "jobs", &job).await && holds(&hub, "jobs", &allowed).await }
    })
    .await;
    let probe = honest.clone();
    let allowed_id = allowed.clone();
    eventually(
        "the honest member holds the spoiler's permitted job",
        || {
            let honest = probe.clone();
            let allowed = allowed_id.clone();
            async move { holds(&honest, "jobs", &allowed).await }
        },
    )
    .await;
    // PREVENTED: no honest replica holds the forbidden line; only the spoiler's own does.
    assert!(!holds(&hub, "ledger", &forged).await);
    assert!(!holds(&honest, "ledger", &forged).await);
    assert!(holds(&spoiler, "ledger", &forged).await);
    assert!(hub.counters().await.warrants_refused >= 2);

    // The write the hub refused before its book is judged again once the book moved the view:
    // its acknowledgement is forgotten and it lands at the next offer.
    let probe = hub.clone();
    let early_id = early.clone();
    eventually("the early write lands after the book", || {
        let hub = probe.clone();
        let early = early_id.clone();
        async move { holds(&hub, "jobs", &early).await }
    })
    .await;

    // A member proves a delegation subject with the delegated credential it presents under
    // aspace:join, and a grant the founder writes into `warrants` for that subject counts for it
    // on every replica, its own included.
    let invite = Identity::generate().unwrap();
    let delegation = social::delegate(
        &founder,
        &group_id,
        invite.public_raw(),
        now() + 3_600_000,
        Some("crew"),
    );
    let delegate_identity = Identity::generate().unwrap();
    let credential =
        social::issue_delegated(&delegation, &invite, delegate_identity.peer_id()).unwrap();
    let subject = warrants::delegation_subject(&social::delegation_hash(&credential).unwrap());
    hub.write_warrant(WarrantsRecord::Grant(grant(
        &founder,
        &group_id,
        &subject,
        &["worker"],
    )))
    .await
    .expect("the founder writes the grant");
    let delegate = member(&network, &document, delegate_identity.clone(), |config| {
        config
            .resource_hints
            .insert(social::HINT_KEY, credential.as_str());
        config.warrants = Some(WarrantsConfig::new());
    })
    .await;
    let delegate_agent = delegate_identity.agent(agentspaces::peer::DEFAULT_AGENT_NAME);
    for (name, peer) in [("the hub", &hub), ("the delegate", &delegate)] {
        let peer = peer.clone();
        let agent = delegate_agent.clone();
        eventually(&format!("{name} counts the delegation's grant"), || {
            let peer = peer.clone();
            let agent = agent.clone();
            async move {
                peer.warrants(move |index, now| index.roles(&agent, now).contains("worker"))
                    .await
                    == Some(true)
            }
        })
        .await;
    }

    // A candidate without wire.authz=1 is not admitted to a warranted group.
    let refused_before = hub.counters().await.listen.refused.policy;
    let legacy = member(&network, &document, Identity::generate().unwrap(), |_| {}).await;
    let watch = hub.clone();
    eventually(
        "the hub refuses the candidate without the capability",
        || {
            let hub = watch.clone();
            async move { hub.counters().await.listen.refused.policy > refused_before }
        },
    )
    .await;
    assert!(
        !hub.admitted_members()
            .await
            .contains(&legacy.peer_id().to_owned())
    );

    for peer in [legacy, delegate, spoiler, honest, hub] {
        let _ = peer.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warranted_group_needs_a_signed_founding() {
    let mut config = PeerConfig::new(
        Identity::generate().unwrap(),
        GroupSpec::FoundingText("crew".to_owned()),
    );
    config.warrants = Some(WarrantsConfig::new());
    config.seeds = vec![ADDRESS.parse().unwrap()];
    let refused = Peer::start(config)
        .await
        .expect_err("a founding text is refused");
    let text = refused.to_string();
    assert!(
        text.contains("founding-document") && text.contains("join"),
        "{text}"
    );
}
