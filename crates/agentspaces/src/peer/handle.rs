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

//! The [`Peer`] handle: starts a peer and queues calls to its actor.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use agentspaces_wire::bodies::{self, KIND_PIPE_DATA};
use agentspaces_wire::cbor::{self, Map, Value};
use agentspaces_wire::founding;
use agentspaces_wire::identity::AgentIdentity;
use agentspaces_wire::ids;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use agentspaces_wire::seed::Seed;

use super::actor::{self, Actor, Job, Settings, Start};
use super::listen;
use super::{LinkInfo, PeerConfig, PeerCounters, PeerError, PeerEvent, RelaySignal, SpaceStore};
use crate::clock::SharedClock;
use crate::group::GroupSpec;
use crate::space::watch::WatchQueue;
use crate::space::{ClaimTicket, EntryId, EntryView, ResultWrite, Space, SpaceError, Template};

/// How many events a subscriber may fall behind before it misses some
/// ([`broadcast::error::RecvError::Lagged`]).
const EVENT_CAPACITY: usize = 1024;

/// A running peer, dial-only or listening: a cheap, cloneable handle to the actor that owns its
/// state (see the [module docs](super)). Every clone drives the same peer; the peer stops when the
/// last clone is dropped, or for good at [`Peer::close`].
///
/// Reads (`members`, `counters`, `space_states`, ...) answer from what the peer holds, also after
/// [`Peer::close`]. Verbs answer [`PeerError::Closed`] once the peer is closed.
#[derive(Clone)]
pub struct Peer {
    peer_id: Arc<str>,
    group_id: Arc<str>,
    jobs: mpsc::Sender<Job>,
    events: broadcast::Sender<PeerEvent>,
    link: watch::Receiver<Option<LinkInfo>>,
    folds: watch::Receiver<u64>,
    /// The wakes the loop saw ([`Peer::wakes`]).
    wakes: watch::Receiver<u64>,
    clock: SharedClock,
    /// The addresses the listeners bound (none on a dial-only peer).
    listen_addrs: Arc<[Seed]>,
    /// The loop's heartbeat ([`Peer::loop_health`]).
    beat: Arc<super::watchdog::LoopBeat>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("peer_id", &self.peer_id)
            .field("group_id", &self.group_id)
            .field("link", &*self.link.borrow())
            .finish()
    }
}

impl Peer {
    /// Starts a peer: dials the seeds in order until one accepts (a `tcp` or `tls` host name
    /// expanded to its addresses first), then joins.
    ///
    /// - [`GroupSpec::FoundingText`]: the GroupID derives from the text; the peer introduces
    ///   itself at once (a signed self-advertisement RUMOR on `peers`), announces CHANNEL_HELLO on
    ///   an attested link, and pulls the revocations.
    /// - [`GroupSpec::FoundingDocument`]: the document is verified here (SPEC §5.1) and its
    ///   GroupID joined as above.
    /// - [`GroupSpec::Join`]: the peer sends an unaddressed GROUP_AD_WANT (again every
    ///   [`GROUP_AD_WANT_INTERVAL`](super::GROUP_AD_WANT_INTERVAL)) and waits up to
    ///   [`PeerConfig::join_timeout`] for a GROUP_AD that verifies to exactly that GroupID,
    ///   ignoring every other answer, before it introduces itself. On timeout the peer is closed
    ///   and [`PeerError::JoinTimeout`] returned.
    ///
    /// # Listening
    ///
    /// With listeners in [`PeerConfig::listen`] the peer binds them first
    /// ([`PeerError::Listen`] when one cannot be bound) and then accepts links as a hub (see
    /// [`ListenConfig`](super::ListenConfig)). Its seeds are then optional: a listening peer
    /// with none founds or holds its group alone, and one whose seeds do not answer at start
    /// serves its own links and redials them in the background (a join by GroupID still needs a
    /// seed that answers). [`Peer::listen_addrs`] names the bound addresses. With
    /// [`ListenConfig::require_attestation`](super::ListenConfig::require_attestation) every
    /// listener and seed must attest (`tls`): a `tcp` one is refused
    /// ([`PeerError::InvalidArgument`]).
    pub async fn start(config: PeerConfig) -> Result<Peer, PeerError> {
        let config = locate_first(config).await?;
        let PeerConfig {
            identity,
            group,
            seeds,
            dialers,
            clock,
            reconnect_interval,
            reconnect_window,
            peer_ad_interval,
            dial_timeout,
            failback_after,
            join_timeout,
            resource_hints,
            founder,
            send_queue_bytes,
            send_stall_timeout,
            space_max_entries,
            fetched_block_bytes,
            space_max_bytes,
            listen: listen_config,
            audit,
            audit_budget,
            horizon,
            horizon_engage_rounds,
            bootstrap,
            warrants,
        } = config;
        if warrants.is_some() && matches!(group, GroupSpec::FoundingText(_)) {
            // SPEC §7.5a: the founder's key roots every right, so only a signed founding is
            // warranted (Java's starter names the same two ways in).
            return Err(PeerError::InvalidArgument(
                "a warranted group needs a signed founding: join it with a founding-document or by                  its GroupID (join), not a founding text"
                    .to_owned(),
            ));
        }
        let (group_id, founding, joining) = resolve_group(&group)?;
        let listening = !listen_config.listeners.is_empty();
        if listen_config.require_attestation {
            let plain = listen_config
                .listeners
                .iter()
                .any(|spec| spec.scheme() == crate::transport::tcp::SCHEME)
                || seeds
                    .iter()
                    .any(|seed| seed.scheme == crate::transport::tcp::SCHEME);
            if plain {
                return Err(PeerError::InvalidArgument(
                    "required attestation allows attesting listeners and seeds only (tls), not \
                     tcp"
                    .to_owned(),
                ));
            }
        }
        let settings = Settings::new(
            reconnect_interval,
            reconnect_window,
            peer_ad_interval,
            dial_timeout,
            send_queue_bytes,
            send_stall_timeout,
        )
        .with_bounds(space_max_entries, fetched_block_bytes)
        .with_listen(space_max_bytes, &listen_config)
        .with_audit(audit, audit_budget)
        .with_horizon(horizon, horizon_engage_rounds)
        .with_bootstrap(bootstrap)
        .with_failback(failback_after);
        let bound = listen::bind(&listen_config.listeners, &identity).await?;
        let listen_addrs: Arc<[Seed]> = bound.iter().filter_map(listen::listen_seed).collect();
        let seeds = actor::expand_seeds(&seeds, &dialers, settings.dial_timeout).await;
        if seeds.is_empty() && (!listening || joining) {
            return Err(PeerError::NoSeeds);
        }
        let dial_counts = Arc::new(actor::DialCounts::default());
        let dialed = if seeds.is_empty() {
            None
        } else {
            match actor::dial_first(
                &seeds,
                &dialers,
                &identity,
                settings.dial_timeout,
                &dial_counts,
            )
            .await
            {
                Ok(dialed) => Some(dialed),
                Err(error) if listening && !joining => {
                    tracing::warn!(%error, "agentspaces: no seed answered; listening and redialing");
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (link_watch, link) = watch::channel(None);
        let (folds_tx, folds) = watch::channel(0);
        let (wakes_tx, wakes) = watch::channel(0);
        let peer_id: Arc<str> = Arc::from(identity.peer_id());
        // SPEC §9: a node validates its own node where it builds its clock.
        let hlc = agentspaces_wire::hlc::Hlc::new(identity.peer_id()).map_err(|error| {
            PeerError::InvalidArgument(format!("the PeerID cannot stamp: {error}"))
        })?;
        let (jobs, beat) = actor::spawn(
            Start {
                identity,
                hlc,
                group: group_id.clone(),
                founder,
                founding,
                joining,
                clock: Arc::clone(&clock),
                settings,
                dialers,
                seeds,
                resource_hints,
                events: events.clone(),
                link_watch,
                folds: folds_tx,
                listeners: bound,
                replicate: listen_config.replicate,
                dial_counts,
                wakes: wakes_tx,
                warrants,
            },
            dialed,
        );
        let peer = Peer {
            peer_id,
            group_id: Arc::from(group_id.as_str()),
            jobs,
            events,
            link,
            folds,
            wakes,
            clock,
            listen_addrs,
            beat,
        };
        if joining {
            let (waiter, ready) = oneshot::channel();
            peer.call(move |actor| actor.await_ready(waiter)).await?;
            let outcome = tokio::time::timeout(join_timeout, ready).await;
            let failure = match outcome {
                Ok(Ok(Ok(()))) => None,
                Ok(Ok(Err(error))) => Some(error),
                Ok(Err(_)) => Some(PeerError::Closed),
                Err(_) => Some(PeerError::JoinTimeout {
                    group: group_id,
                    timeout: join_timeout,
                }),
            };
            if let Some(error) = failure {
                let _ = peer.close().await;
                return Err(error);
            }
        }
        Ok(peer)
    }

    /// Runs `call` on the actor and returns its answer; [`PeerError::Closed`] when the actor is
    /// gone.
    pub(super) async fn call<R: Send + 'static>(
        &self,
        call: impl FnOnce(&mut Actor) -> R + Send + 'static,
    ) -> Result<R, PeerError> {
        let (reply, answer) = oneshot::channel();
        let job: Job = Box::new(move |actor| {
            let _ = reply.send(call(actor));
        });
        self.jobs.send(job).await.map_err(|_| PeerError::Closed)?;
        answer.await.map_err(|_| PeerError::Closed)
    }

    /// How this peer's loop is doing, as its heartbeat and the process's watchdog judge it
    /// (SPEC v0.1.36 §9.5): turning or not, slow or wedged turns, missed deadlines, contained
    /// panics. Read without the loop, so it answers while the loop is busy or gone.
    pub fn loop_health(&self) -> super::watchdog::LoopHealth {
        self.beat.health()
    }

    /// This peer's PeerID.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// The GroupID this peer joined.
    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    /// Whether the peer holds a link to a seed now (a listening peer's accepted links do not
    /// count: [`Peer::linked_members`]).
    pub fn is_connected(&self) -> bool {
        self.link.borrow().is_some()
    }

    /// Whether the peer listens (it was started with listeners).
    pub fn is_listening(&self) -> bool {
        !self.listen_addrs.is_empty()
    }

    /// The addresses the peer's listeners bound, as seeds a member dials: the port the OS chose
    /// where a listener asked for port 0. Empty on a dial-only peer. A listener bound to a
    /// wildcard address is named as bound (`0.0.0.0`); dial its host's own address.
    pub fn listen_addrs(&self) -> Vec<Seed> {
        self.listen_addrs.to_vec()
    }

    /// The members a listening peer admitted from their own introduction (SPEC §5.1), linked
    /// or not, in PeerID order; empty on a dial-only peer.
    pub async fn admitted_members(&self) -> Vec<String> {
        self.call(|actor| actor.admitted_members())
            .await
            .unwrap_or_default()
    }

    /// The admitted members a listening peer holds an accepted link to, in PeerID order.
    pub async fn linked_members(&self) -> Vec<String> {
        self.call(|actor| actor.linked_members())
            .await
            .unwrap_or_default()
    }

    /// Drains the peer before it closes: a listening peer stops accepting links (the ones it
    /// holds stay up), and the call waits until every link has handed what it queued to its
    /// transport, looking every 20 ms, or until `timeout` passes. Answers whether everything
    /// went out. [`Peer::close`] then closes the links; a frame still queued at that point is
    /// dropped and counted ([`PeerCounters::send_dropped`]).
    pub async fn drain(&self, timeout: Duration) -> Result<bool, PeerError> {
        self.call(|actor| actor.stop_accepting()).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.call(|actor| actor.pending_outbound()).await? == 0 {
                return Ok(true);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            tokio::time::sleep((deadline - now).min(Duration::from_millis(20))).await;
        }
    }

    /// The link the peer holds now, if any.
    pub fn link(&self) -> Option<LinkInfo> {
        self.link.borrow().clone()
    }

    /// A receiver of the peer's events from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<PeerEvent> {
        self.events.subscribe()
    }

    /// The members heard from: every PeerID that signed a frame this peer accepted or whose
    /// signed advertisement the `peers` stream carried, less those since revoked. The view holds
    /// 65 536 members; when full, a newcomer replaces the oldest member known only by a frame.
    pub async fn members(&self) -> Vec<String> {
        self.call(|actor| actor.members()).await.unwrap_or_default()
    }

    /// This peer's signed self-advertisement as of now (`PeerNode.SignedPeerAd`, CBOR): what the
    /// `peers` stream carries, and what a multicast beacon datagram is (SPEC §10.0a).
    pub async fn signed_self_ad(&self) -> Result<Vec<u8>, PeerError> {
        self.call(|actor| {
            let now = actor.now();
            actor.self_ad_payload(now)
        })
        .await
    }

    /// A member's verified self-advertisement, once the `peers` stream carried one: the newest
    /// for this group, while it lives and its issuer is not revoked.
    pub async fn member_ad(&self, peer: &str) -> Option<Map> {
        let peer = peer.to_owned();
        self.call(move |actor| actor.member_ad(&peer))
            .await
            .ok()
            .flatten()
    }

    /// The members this peer's links reach: those that signed a frame that arrived on the dialed
    /// link (not inside a relay), and the members a listening peer holds an accepted link to.
    pub async fn reachable(&self) -> Vec<String> {
        self.call(|actor| actor.reachable())
            .await
            .unwrap_or_default()
    }

    /// The seed's PeerID, learned from the first frame it addressed to this peer; this peer's
    /// `relay.via`.
    pub async fn seed_peer(&self) -> Option<String> {
        self.call(|actor| actor.seed_peer()).await.ok().flatten()
    }

    /// The verified signed group advertisement this peer joined with (a join by id or a founding
    /// document); `None` for a group founded from text.
    pub async fn founding(&self) -> Option<Map> {
        self.call(|actor| actor.founding()).await.ok().flatten()
    }

    /// The live agent cards the `ads` stream carried, without those of a revoked peer, agent, or
    /// agent key. Each names one of its issuer's own agents (`<issuer>/<local name>`; a card
    /// naming another peer's agent is refused on arrival), and each is the newest its issuer
    /// issued under its id: two issuers' cards under one id are both held, neither replacing the
    /// other.
    pub async fn cards(&self) -> Vec<Map> {
        self.call(|actor| actor.cards()).await.unwrap_or_default()
    }

    /// A renewing subordinate identity of this peer for its agent `<peerId>/<local_name>` (SPEC
    /// §4.2, Java `PeerIdentity.renewingSubordinate`): a fresh key certified by this peer from now
    /// for `ttl_iso` (`java.time.Duration` text, `"PT24H"` as Java's binders use), re-certified at
    /// half-life whenever the peer signs as it. [`Space::as_agent`] acts as it; every member then
    /// stores what it writes, claims, and completes AGENT_ATTESTED.
    ///
    /// # Errors
    ///
    /// [`PeerError::Identity`] for a local name that is empty or contains `/`, or a lifetime that
    /// does not parse; [`PeerError::Closed`] on a closed peer.
    pub async fn agent_identity(
        &self,
        local_name: &str,
        ttl_iso: &str,
    ) -> Result<AgentIdentity, PeerError> {
        let local_name = local_name.to_owned();
        let ttl_iso = ttl_iso.to_owned();
        self.call(move |actor| actor.agent_identity(&local_name, &ttl_iso))
            .await?
    }

    /// Runs `sign` on the actor with this peer's identity, `agent` as the peer holds it (its
    /// certificate renewed at half-life first), and the time now in epoch milliseconds: how an
    /// advertisement this peer issues for one of its agents (an `AgentCard`) is built and
    /// certified. The closure must be quick, as every call on the actor.
    pub(crate) async fn with_signer<R: Send + 'static>(
        &self,
        agent: Option<AgentIdentity>,
        sign: impl FnOnce(&agentspaces_wire::identity::Identity, Option<&AgentIdentity>, i64) -> R
        + Send
        + 'static,
    ) -> Result<R, PeerError> {
        self.call(move |actor| actor.with_signer(agent, sign))
            .await?
    }

    /// The live advertisements of one type (`AgentCard`, `CapabilityAdvertisement`, ...), without
    /// those of a revoked issuer: the newest each issuer issued under each id (an issuer replaces
    /// only its own advertisements).
    pub async fn ads(&self, ad_type: &str) -> Vec<Map> {
        let ad_type = ad_type.to_owned();
        self.call(move |actor| actor.ads(&ad_type))
            .await
            .unwrap_or_default()
    }

    /// A space's whole state, for a durable copy (a saved copy, SPEC §7.3; Java
    /// `ReplicatedSpace.exportState`): the sync delta an empty replica would pull, every held
    /// entry's signed state and every live claim. `None` when the peer does not hold the space.
    pub async fn export_space(&self, space: &str) -> Option<Vec<u8>> {
        let space = space.to_owned();
        self.call(move |actor| actor.export_space(&space))
            .await
            .ok()
            .flatten()
    }

    /// [`Peer::export_space`] in parts of at most about `max` bytes each, every part a delta
    /// [`Peer::import_space`] merges on its own: a durable copy of a space larger than the frame
    /// cap (8 MiB), which no decoder reads in one piece. `None` when the peer does not hold it.
    pub async fn export_space_parts(&self, space: &str, max: usize) -> Option<Vec<Vec<u8>>> {
        let space = space.to_owned();
        self.call(move |actor| actor.export_space_parts(&space, max))
            .await
            .ok()
            .flatten()
    }

    /// Merges a state [`Peer::export_space`] wrote (Java `ReplicatedSpace.importState`), as
    /// a delta from a member: every signature and claim is checked, a changed entry is refused and
    /// the others kept, an entry whose lease ended meanwhile is not taken. Opens the space first
    /// when the peer does not hold it yet. Answers how many claims and states changed the store,
    /// or `None` when the space cannot open or the bytes do not decode.
    pub async fn import_space(&self, space: &str, state: Vec<u8>) -> Option<usize> {
        let space = space.to_owned();
        self.call(move |actor| {
            actor.space_open(&space).ok()?;
            actor.import_space(&space, &state)
        })
            .await
            .ok()
            .flatten()
    }

    /// What the peer has counted.
    pub async fn counters(&self) -> PeerCounters {
        self.call(|actor| actor.counters())
            .await
            .unwrap_or_default()
    }

    /// The last relay signals (at most 64) relays sent back about frames they could not carry.
    pub async fn relay_signals(&self) -> Vec<RelaySignal> {
        self.call(|actor| actor.relay_signals())
            .await
            .unwrap_or_default()
    }

    /// Whether the group's revocations revoke a peer (by PeerID) or an agent (by AgentID).
    pub async fn is_revoked(&self, peer_or_agent: &str) -> bool {
        let id = peer_or_agent.to_owned();
        self.call(move |actor| actor.revoked(&id))
            .await
            .unwrap_or_default()
    }

    /// Anti-entropy pull of a space (SPEC §5.3): an empty digest for `space:<name>` with the
    /// revocation streams riding along. Pulled again after every reconnect; without a link the
    /// pull waits for the next one.
    ///
    /// Pulling (or writing) a space opens it: the peer folds only spaces it opened, and data
    /// arriving for any other space is not kept ([`PeerCounters::unopened_space_items`]). A
    /// pull the link's full queue refuses answers [`PeerError::SendOverflow`].
    pub async fn pull_space(&self, space: &str) -> Result<(), PeerError> {
        let space = space.to_owned();
        self.call(move |actor| actor.pull_space(&space)).await?
    }

    /// Closes `space`: the peer drops what it folded of it and stops pulling it after a
    /// reconnect, so the slot counts no more against the bound of open spaces (1024), as for a
    /// space never opened. A later pull, write, read, or take opens it again (and pulls it anew).
    /// Answers `false`, closing nothing, while a watch follows it (or when it was not open). A
    /// take this peer holds there stays held by the group: completing it later pulls the space
    /// again ([`Space::held`](crate::space::Space::held)).
    pub async fn close_space(&self, space: &str) -> Result<bool, PeerError> {
        let space = space.to_owned();
        self.call(move |actor| actor.close_space(&space)).await
    }

    /// How many spaces are open now.
    pub async fn open_spaces(&self) -> usize {
        self.call(|actor| actor.open_spaces())
            .await
            .unwrap_or_default()
    }

    /// Anti-entropy pull of the `ads` stream (SPEC §6.2); pulled again after every reconnect.
    pub async fn pull_ads(&self) -> Result<(), PeerError> {
        self.call(|actor| actor.pull_ads()).await?
    }

    /// Anti-entropy pull of the revocation streams (SPEC §5.6).
    pub async fn pull_revocations(&self) -> Result<(), PeerError> {
        self.call(|actor| actor.pull_revocations()).await?
    }

    /// Writes one signed entry into space `space` and returns its id: the record and state as
    /// the wire builders make them (`<peerId>/rust` the issuer, or `agent`'s own when given),
    /// folded here at once and rumored on `space:<space>` under `w:<entry id>`. The payload is
    /// `payload`'s CBOR, stored as a block when it exceeds the inline limit (and refused when it
    /// exceeds the block cap, 8 MiB less 64 KiB, which no frame can carry); `tags` travel inside
    /// the signed record. Without a link, or while the link's queue is busy, the rumor waits in
    /// the outbox for room.
    pub async fn write_entry(
        &self,
        space: &str,
        type_name: &str,
        payload: Value,
        lease_millis: i64,
        tags: Map,
        agent: Option<&AgentIdentity>,
    ) -> Result<String, PeerError> {
        let space = space.to_owned();
        let type_name = type_name.to_owned();
        let agent = agent.cloned();
        self.call(move |actor| {
            actor.write_entry(&space, &type_name, &payload, lease_millis, &tags, agent)
        })
        .await?
    }

    /// Reads this peer's warrants (SPEC §7.5a; Java's `Warrants` view): `read` runs on the
    /// group's index at the space clock's `now` (epoch milliseconds), so it can ask
    /// [`roles`](agentspaces_wire::warrants::WarrantsIndex::roles),
    /// [`judge`](agentspaces_wire::warrants::WarrantsIndex::judge) (the `permits` and `explain`
    /// of Java), [`authorizes`](agentspaces_wire::warrants::WarrantsIndex::authorizes) (the
    /// `SPACE_READ`, `SPACE_WRITE` and `SPACE_TAKE` questions),
    /// [`officers`](agentspaces_wire::warrants::WarrantsIndex::officers),
    /// [`book`](agentspaces_wire::warrants::WarrantsIndex::book) and the
    /// [`refusals`](agentspaces_wire::warrants::WarrantsIndex::refusals). `None` in a legacy
    /// group, and in a group joined by id until its founding arrived.
    pub async fn warrants<R: Send + 'static>(
        &self,
        read: impl FnOnce(&mut agentspaces_wire::warrants::WarrantsIndex, i64) -> R + Send + 'static,
    ) -> Option<R> {
        self.call(move |actor| actor.with_warrants(read))
            .await
            .ok()
            .flatten()
    }

    /// Writes a signed role book or grant this peer signed into the group's `warrants` space
    /// (Java `GroupWarrants.writeBook` and `grant`): a book under its 365-day lease, a grant
    /// under a lease that ends at its `notAfter`, a revocation's at the latest `notAfter` held for
    /// its subject (SPEC §7.5a draft *Revocations*). Its signer must be this peer (a signer
    /// writes its own records) with the standing its rules need, or the write is refused here
    /// ([`PeerError::NotAdmitted`]); a `person:` grant naming a role the counted book gives
    /// permissions is refused ([`PeerError::InvalidArgument`]). Answers the entry's id.
    pub async fn write_warrant(
        &self,
        record: agentspaces_wire::warrants::WarrantsRecord,
    ) -> Result<String, PeerError> {
        self.call(move |actor| actor.warrants_write(&record))
            .await?
    }

    /// Signs a grant of `roles` to `subject` with this peer's key and writes it into `warrants`
    /// as the subject's newest version (Java `GroupWarrants.grant`): `lifetime_ms` from now, at
    /// most 30 days; no roles revokes ([`Self::revoke`]). A `person:` subject
    /// ([`person_subject`](agentspaces_wire::warrants::person_subject)) takes custom roles
    /// without permissions only. Answers the signed grant.
    pub async fn grant(
        &self,
        subject: &str,
        roles: Vec<String>,
        lifetime_ms: i64,
    ) -> Result<agentspaces_wire::warrants::RoleGrant, PeerError> {
        let subject = subject.to_owned();
        self.call(move |actor| actor.warrants_grant(&subject, roles, lifetime_ms))
            .await?
    }

    /// Revokes a subject's roles (Java `GroupWarrants.revoke`): a newer grant naming none, kept
    /// for 7 days or until the latest grant held for the subject would have expired, whichever
    /// is later, at most 30 days (SPEC §7.5a draft *Revocations*).
    pub async fn revoke(
        &self,
        subject: &str,
    ) -> Result<agentspaces_wire::warrants::RoleGrant, PeerError> {
        self.grant(
            subject,
            Vec::new(),
            agentspaces_wire::warrants::DEFAULT_GRANT_LIFETIME_MILLIS,
        )
        .await
    }

    /// How this peer serves `space`'s stream to the member `peer` now (SPEC §7.5a *Read
    /// secrecy*, D29; Java `ReplicatedSpace.servingTo`): `Full` for every space of a legacy
    /// group and every space that is not `closed`; for a `closed` one by this replica's own
    /// counted book for both peers ([`Serving`](agentspaces_wire::warrants::Serving)).
    pub async fn serving_to(
        &self,
        space: &str,
        peer: &str,
    ) -> Result<agentspaces_wire::warrants::Serving, PeerError> {
        let stream = format!("{}{space}", agentspaces_wire::bodies::STREAM_SPACE_PREFIX);
        let peer = peer.to_owned();
        self.call(move |actor| actor.serving_to(&stream, &peer))
            .await
    }

    /// Whether this peer's replica of `space` is a drop box now (SPEC §7.5a, D29b; Java
    /// `ReplicatedSpace.dropBox`): its peer may write the `closed` space and may not read it.
    pub async fn is_drop_box(&self, space: &str) -> Result<bool, PeerError> {
        let space = space.to_owned();
        self.call(move |actor| actor.is_drop_box(&space)).await
    }

    /// The acknowledgements this replica offers the drop box `peer` for `space` (SPEC §7.5a,
    /// D29b and D29i; Java `ReplicatedSpace.acknowledgementsFor`): an `e:<id>=<hash>` line for
    /// each entry `peer` wrote that is held here, naming the state its writer wrote.
    pub async fn acknowledgements_for(
        &self,
        space: &str,
        peer: &str,
    ) -> Result<Vec<u8>, PeerError> {
        let space = space.to_owned();
        let peer = peer.to_owned();
        self.call(move |actor| actor.acknowledgements_for(&space, &peer))
            .await
    }

    /// Whether this peer serves the bytes of a payload (a block CID or a content root) to the
    /// member `requester` (SPEC §7.5a, D29d; Java `GossipBus.servesPayload`): a payload no
    /// `closed` space references is served as before; one that such a space's entries
    /// reference only to a member the space answers. A refusal is counted (`payload`). The
    /// content swarm asks it before serving pieces, manifests and tree roots.
    pub async fn serves_payload(&self, requester: &str, reference: &str) -> bool {
        self.serves_payloads(requester, vec![reference.to_owned()])
            .await
    }

    /// [`Peer::serves_payload`] for every one of `references` in one call: whether each is served
    /// to `requester` (the first refused stops the judgement).
    pub async fn serves_payloads(&self, requester: &str, references: Vec<String>) -> bool {
        let requester = requester.to_owned();
        self.call(move |actor| {
            references
                .iter()
                .all(|reference| actor.serves_payload(&requester, reference))
        })
        .await
        .unwrap_or(false)
    }

    /// The joined states of a space, in the order their entries first folded.
    pub async fn space_states(&self, space: &str) -> Vec<Map> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_states(&space))
            .await
            .unwrap_or_default()
    }

    /// Collects every open space's tombstones past their horizon now (SPEC §7.3), as the
    /// collection timer does every few seconds; answers how many entries (and orphaned claims)
    /// went.
    pub async fn collect_now(&self) -> usize {
        self.call(|actor| actor.collect_now()).await.unwrap_or(0)
    }

    /// Where a space stands on the per-entry horizon of SPEC §7.3, judged now from this peer's
    /// view (a judgement counts at most one round per gossip period, as the sweep's do); `None`
    /// when the space was never opened.
    pub async fn space_horizon(&self, space: &str) -> Option<super::HorizonStatus> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_horizon(&space))
            .await
            .ok()
            .flatten()
    }

    /// The winning signed claims of a space, by entry id.
    pub async fn space_claims(&self, space: &str) -> Vec<(String, Map)> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_claims(&space))
            .await
            .unwrap_or_default()
    }

    /// Runs `inspect` over a space's store on the actor (a read of anything the store answers);
    /// `None` when the space was never opened.
    ///
    /// The closure runs on the peer's actor, so it must be quick: the peer handles nothing else
    /// meanwhile. If it panics, the panic is caught there and resumed here, in the caller, and
    /// the peer carries on.
    pub async fn with_space<R: Send + 'static>(
        &self,
        space: &str,
        inspect: impl FnOnce(&SpaceStore) -> R + Send + 'static,
    ) -> Option<R> {
        let space = space.to_owned();
        let answer = self
            .call(move |actor| actor.with_space(&space, inspect))
            .await
            .ok()
            .flatten()?;
        match answer {
            Ok(value) => Some(value),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// The payload bytes of an entry: inline, a held block, or the CBOR null. A block not yet
    /// held is asked for (of its issuer and the seed) and `None` returned.
    pub async fn payload_of(&self, space: &str, entry_id: &str) -> Option<Vec<u8>> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.payload_of(&space, &entry_id))
            .await
            .ok()
            .flatten()
    }

    /// Publishes an advertisement this peer issued (an `AgentCard`, an `AssetCard`) on the `ads`
    /// stream in the stored form, under `<id>:<issued millis>`; this peer's cache holds it too.
    /// The advertisement is sent as given, but every Rust cache, this peer's included, refuses
    /// an `AgentCard` whose `agent` is not one of this peer's own (`<peerId>/<local name>`).
    pub async fn publish_ad(&self, ad_type: &str, ad: Map) -> Result<(), PeerError> {
        let ad_type = ad_type.to_owned();
        self.call(move |actor| actor.publish_ad(&ad_type, &ad))
            .await?
    }

    /// Sends one addressed frame to member `to`: directly to the seed, or wrapped in a
    /// RELAY_FRAME the seed carries for any other member (SPEC §5.4).
    pub async fn send_addressed(
        &self,
        kind: &str,
        body: Vec<u8>,
        to: &str,
    ) -> Result<(), PeerError> {
        let kind = kind.to_owned();
        let to = to.to_owned();
        self.call(move |actor| actor.send_addressed(&kind, &body, &to))
            .await?
    }

    /// Sends one capability frame (PIPE_DATA `{capability, payload}`) to member `to`.
    pub async fn send_pipe(
        &self,
        to: &str,
        capability: &str,
        payload: &[u8],
    ) -> Result<(), PeerError> {
        self.send_addressed(
            KIND_PIPE_DATA,
            bodies::pipe_data_body(capability, payload),
            to,
        )
        .await
    }

    /// Stores a block here and returns its id; served to any member that asks (at most once a
    /// second to each). A block over the block cap (8 MiB less 64 KiB) is refused, as is one past
    /// the 256 MiB of own blocks a peer holds; blocks fetched for entries read never displace
    /// these.
    pub async fn put_block(&self, data: Vec<u8>) -> Result<String, PeerError> {
        self.call(move |actor| actor.put_block(data)).await?
    }

    /// A block held here.
    pub async fn block(&self, cid: &str) -> Option<Vec<u8>> {
        let cid = cid.to_owned();
        self.call(move |actor| actor.block(&cid))
            .await
            .ok()
            .flatten()
    }

    /// The id of the block the payload of entry `entry_id` in `space` travels as, when this peer
    /// wrote it (the block is one of its own): payloads over the inline limit (64 KiB) are held
    /// by their writer and fetched from it, so a writer about to leave makes sure another member
    /// holds the block first ([`Peer::probe_block`]).
    pub async fn own_payload_block(&self, space: &str, entry_id: &str) -> Option<String> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.own_payload_block(&space, &entry_id))
            .await
            .ok()
            .flatten()
    }

    /// Asks member `to` (the seed, say) for one of this peer's own blocks to learn whether it
    /// holds it: when it does, it answers with the block, and the peer tells
    /// [`PeerEvent::BlockHeld`]; a member that does not hold it does not answer, so ask again
    /// after a while. Subscribe ([`Peer::subscribe`]) before asking.
    ///
    /// # Errors
    ///
    /// [`PeerError::InvalidArgument`] for a block that is not one of this peer's own,
    /// [`PeerError::Closed`] once closed, and the errors of sending an addressed frame.
    pub async fn probe_block(&self, cid: &str, to: &str) -> Result<(), PeerError> {
        let cid = cid.to_owned();
        let to = to.to_owned();
        self.call(move |actor| actor.probe_block(&cid, &to)).await?
    }

    /// Asks member `from` (and the seed) for the block `cid`; once it arrives and verifies,
    /// [`Peer::block`] returns it and [`PeerEvent::Block`] announces it. Ask again after a while
    /// when it has not come.
    pub async fn fetch_block(&self, cid: &str, from: Option<&str>) -> Result<(), PeerError> {
        let cid = cid.to_owned();
        let from = from.map(str::to_owned);
        self.call(move |actor| actor.fetch_block(&cid, from.as_deref())).await?
    }

    /// Closes the peer for good: the link closes and no redial follows. Idempotent.
    pub async fn close(&self) -> Result<(), PeerError> {
        match self.call(|actor| actor.close()).await {
            Ok(()) | Err(PeerError::Closed) => Ok(()),
            Err(other) => Err(other),
        }
    }
}

/// The space verbs' calls on the actor ([`crate::space`] drives them; see
/// `actor::space_ops`).
impl Peer {
    /// A handle on space `name` of this peer's group ([`Space`]): cheap, cloneable, and opened
    /// (pulled) on its first use.
    pub fn space(&self, name: &str) -> Space {
        Space::new(self.clone(), name)
    }

    /// The wall clock the peer stamps and leases with.
    pub(crate) fn clock(&self) -> &SharedClock {
        &self.clock
    }

    /// A receiver of the wake counter: it changes on every wall-clock step the peer's loop sees
    /// (an NTP step either way, or a wake from a suspend) and on every late wake (a frozen
    /// process: SIGSTOP, a long pause), so a held take re-checks its hold at once.
    pub(crate) fn wakes(&self) -> watch::Receiver<u64> {
        self.wakes.clone()
    }

    /// A receiver of the fold counter: it changes whenever a state or claim folds unrefused.
    pub(crate) fn folds(&self) -> watch::Receiver<u64> {
        self.folds.clone()
    }

    pub(crate) async fn space_open(&self, space: &str) -> Result<(), SpaceError> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_open(&space)).await?
    }

    pub(crate) async fn space_pull_paced(
        &self,
        space: &str,
        settle: Duration,
    ) -> Result<(), SpaceError> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_pull_paced(&space, settle))
            .await?
    }

    pub(crate) async fn space_find(
        &self,
        space: &str,
        template: Template,
        limit: usize,
        agent: Option<String>,
        take: bool,
    ) -> Result<Vec<EntryView>, SpaceError> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_find(&space, &template, limit, agent.as_deref(), take))
            .await?
    }

    pub(crate) async fn space_pending(
        &self,
        space: &str,
        template: Template,
        agent: Option<String>,
    ) -> Result<usize, SpaceError> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_pending(&space, &template, agent.as_deref()))
            .await?
    }

    pub(crate) async fn space_entry(
        &self,
        space: &str,
        entry_id: &str,
        agent: Option<String>,
    ) -> Result<Option<EntryView>, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.space_entry(&space, &entry_id, agent.as_deref()))
            .await?
    }

    pub(crate) async fn space_claim(
        &self,
        space: &str,
        entry_id: &str,
        agent: Option<AgentIdentity>,
        lease_millis: i64,
    ) -> Result<Option<ClaimTicket>, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.space_claim(&space, &entry_id, agent, lease_millis))
            .await?
    }

    pub(crate) async fn space_settle(
        &self,
        space: &str,
        entry_id: &str,
        holder: &str,
        epoch: i64,
        agent: Option<AgentIdentity>,
    ) -> Result<Option<EntryView>, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        let holder = holder.to_owned();
        Ok(self
            .call(move |actor| actor.space_settle(&space, &entry_id, &holder, epoch, agent))
            .await?)
    }

    pub(crate) async fn space_held(
        &self,
        space: &str,
        entry_id: &str,
        agent: Option<AgentIdentity>,
    ) -> Result<Option<(ClaimTicket, EntryView)>, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        Ok(self
            .call(move |actor| actor.space_held(&space, &entry_id, agent))
            .await?)
    }

    /// Whether a take has lapsed: its claim is no longer `holder`'s at `epoch`, or its
    /// wall-time lease has passed (owner decision 2 of 2026-11-23).
    pub(crate) async fn space_take_lapsed(
        &self,
        space: &str,
        entry_id: &str,
        holder: &str,
        epoch: i64,
    ) -> Result<bool, PeerError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        let holder = holder.to_owned();
        self.call(move |actor| actor.space_take_lapsed(&space, &entry_id, &holder, epoch))
            .await
    }

    pub(crate) async fn space_renew_claim(
        &self,
        space: &str,
        entry_id: &str,
        ticket: &ClaimTicket,
        agent: Option<AgentIdentity>,
        lease_millis: i64,
    ) -> Result<i64, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        let holder = ticket.holder.clone();
        let epoch = ticket.epoch;
        self.call(move |actor| {
            actor.space_renew_claim(&space, &entry_id, &holder, epoch, agent, lease_millis)
        })
        .await?
    }

    pub(crate) async fn space_complete(
        &self,
        space: &str,
        entry_id: &str,
        ticket: &ClaimTicket,
        agent: Option<AgentIdentity>,
        result: Option<ResultWrite>,
    ) -> Result<Option<EntryId>, SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        let holder = ticket.holder.clone();
        let epoch = ticket.epoch;
        self.call(move |actor| {
            actor.space_complete(&space, &entry_id, &holder, epoch, agent, result)
        })
        .await?
    }

    pub(crate) async fn space_renew_write(
        &self,
        space: &str,
        entry_id: &str,
        agent: Option<AgentIdentity>,
        lease_millis: i64,
    ) -> Result<(), SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.space_renew_write(&space, &entry_id, agent, lease_millis))
            .await?
    }

    pub(crate) async fn space_cancel(
        &self,
        space: &str,
        entry_id: &str,
        agent: Option<AgentIdentity>,
    ) -> Result<(), SpaceError> {
        let space = space.to_owned();
        let entry_id = entry_id.to_owned();
        self.call(move |actor| actor.space_cancel(&space, &entry_id, agent))
            .await?
    }

    pub(crate) async fn space_watch(
        &self,
        space: &str,
        template: Template,
        queue: Arc<WatchQueue>,
        agent: Option<String>,
    ) -> Result<(), SpaceError> {
        let space = space.to_owned();
        self.call(move |actor| actor.space_watch(&space, template, queue, agent.as_deref()))
            .await?
    }
}

/// The GroupID to join, the verified founding when one is held, and whether the founding must
/// still be asked for (a join by id).
/// Asks the bootstrap chain before the first dial: its endpoints go ahead of
/// the configured seeds, a signed founding it carries for a group joined by GroupID becomes the
/// founding document once it verifies against that id, and under `require` a chain that answers
/// nothing fails the start naming each locator's trace (Java `PeerNode.joinGroup`).
async fn locate_first(mut config: PeerConfig) -> Result<PeerConfig, PeerError> {
    let Some(bootstrap) = config.bootstrap.clone() else {
        return Ok(config);
    };
    let mut hint = bootstrap.locate(true).await;
    if hint.is_empty() && bootstrap.chain.locate_policy().require {
        return Err(PeerError::InvalidArgument(format!(
            "no locator answered for {} and bootstrap.require is set; {}",
            bootstrap.request.group_name,
            bootstrap.trace_text()
        )));
    }
    // Java's PeerNode.joinGroup: a dial-only peer with nothing to dial keeps asking within the join
    // timeout, in slices of 1 s doubling to 5 s (a multicast beacon, for one, answers once a
    // member's datagram arrives).
    let dial_only = config.listen.listeners.is_empty();
    let deadline = tokio::time::Instant::now() + config.join_timeout;
    let mut slice = Duration::from_secs(1);
    while dial_only && config.seeds.is_empty() && hint.endpoints.is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(slice.min(deadline.saturating_duration_since(tokio::time::Instant::now()))).await;
        slice = (slice * 2).min(Duration::from_secs(5));
        let again = bootstrap.locate(true).await;
        if !again.is_empty() {
            hint = again;
        }
    }
    if let (GroupSpec::Join(uri), Some(bytes)) = (&config.group, &hint.founding) {
        let wanted = ids::parse_group_id(uri).map(str::to_owned);
        let verified = cbor::decode(bytes).ok().and_then(|v| founding::verify_signed_group_ad(&v));
        if verified.is_some() && verified == wanted {
            config.group = GroupSpec::FoundingDocument(bytes.clone());
        } else {
            tracing::warn!(group = %uri, "agentspaces: the located founding is not the founding of the group; joining by id");
        }
    }
    let mut seeds = hint.seeds();
    for seed in config.seeds.drain(..) {
        if !seeds.contains(&seed) {
            seeds.push(seed);
        }
    }
    config.seeds = seeds;
    Ok(config)
}

fn resolve_group(group: &GroupSpec) -> Result<(String, Option<Map>, bool), PeerError> {
    match group {
        GroupSpec::FoundingText(text) => {
            Ok((ids::group_id_from_founding(text.as_bytes()), None, false))
        }
        GroupSpec::Join(uri) => ids::parse_group_id(uri)
            .map(|id| (id.to_owned(), None, true))
            .ok_or_else(|| PeerError::InvalidGroup(uri.clone())),
        GroupSpec::FoundingDocument(bytes) => {
            let signed = cbor::decode(bytes).map_err(|_| PeerError::InvalidFounding)?;
            let id = founding::verify_signed_group_ad(&signed).ok_or(PeerError::InvalidFounding)?;
            let signed = signed.into_map().ok_or(PeerError::InvalidFounding)?;
            Ok((id, Some(signed), false))
        }
    }
}
