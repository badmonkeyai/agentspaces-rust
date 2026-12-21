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

//! A warranted group's warrants on this peer (SPEC §7.5a), the Rust
//! counterpart of Java's `GroupWarrants` and `WarrantsAdmission` over the
//! sans-IO [`WarrantsIndex`]:
//!
//! - *The hints.* The peer advertises `wire.authz=1` and carries under `aspace:roles` the
//!   grants only it holds (its launcher's, or a counted grant for one of its subjects that it
//!   does not read from the `warrants` space). It reads every member's `aspace:roles`, and proves
//!   each member's `delegation:<hash>` subject from the delegated credential it presents under
//!   `aspace:join` (or a configured hint key), with the delegation's expiry and its signer's
//!   trust (D25) applied at each judgement. A listening peer admits no candidate without
//!   `wire.authz=1` but the founder, and neither peer holds such a member's advertisement.
//! - *The writer's check.* A write, a take, a completion and a write renewal that the warrants
//!   would refuse fail here with the explanation, before anything is signed or sent. A take
//!   skips an entry the agent may not take, and fails at once only when it has no take right in
//!   the space at all.
//! - *The replica's check.* Every inbound state and claim that verified is judged per entry for
//!   the transition's actor, as Java's `admitsState` and `mergeClaim` do: a new entry or a
//!   renewal by its writer (`write`), a completion and a claim by its holder (`take`); a
//!   withdrawal or a state already held is no privilege. A refusal on evidence that may be late
//!   is acknowledged in the space's digest and forgotten whenever the warrants move, so
//!   anti-entropy offers it again; a forged book or grant in `warrants` is dropped unacknowledged
//!   and counted. Before the book counts every space is `closed` (D27). A claim on an entry this
//!   replica does not hold yet is not judged (D50): it waits, acknowledged, and is judged by the
//!   entry's real writer when the record arrives, before a completion authenticates against it.
//! - *The reader's check (D29h).* An agent's local reads of a `closed` space follow the read
//!   judgement for its own subjects ([`Actor::read_judgement`], [`Actor::agent_reads_entry`]);
//!   whom the space is served to is [`secrecy`](super::secrecy)'s.
//!
//! A legacy group (no [`WarrantsConfig`](crate::peer::WarrantsConfig)) builds none of this and
//! its frames and advertisements are unchanged.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use agentspaces_wire::cbor::{self, Map, Value};
use agentspaces_wire::hlc::Stamp;
use agentspaces_wire::records;
use agentspaces_wire::serving;
use agentspaces_wire::social;
use agentspaces_wire::warrants::{
    self, Offer, PEER_ASKS, PendingClaims, RoleGrant, WarrantsIndex, WarrantsRecord,
};

use super::{Actor, founder_of};
use crate::peer::{DEFAULT_AGENT_NAME, PeerError, WarrantsConfig};

/// How often one refusal of one writer, space and reason is logged (Java `Refusals`).
const LOG_EVERY: Duration = Duration::from_secs(60);
/// The most refusal log keys remembered.
const MAX_LOG_KEYS: usize = 4096;
/// Past this many refusals remembered for one space, only those its digest still acknowledges
/// are kept (the acknowledgements themselves are capped at 8192 per space, SPEC §9.2 R7).
const MAX_REMEMBERED_REFUSALS: usize = 2 * 8192;

/// The warrants of the one warranted group a peer is in.
pub(in crate::peer) struct WarrantsState {
    /// The grants the configuration handed this peer before it joined (AZ-J-02), but a
    /// `person:` grant, which never rides the `aspace:roles` hint.
    sourced: Vec<RoleGrant>,
    /// The hint keys whose values are delegated credentials: `aspace:join` first.
    credential_hints: Vec<String>,
    /// The index, once the founder is known (a join by GroupID learns it from the founding).
    index: Option<WarrantsIndex>,
    /// The index's [`WarrantsIndex::changes`] last acted on.
    seen: u64,
    /// The `aspace:roles` value this peer publishes, if any.
    published: Option<String>,
    /// The refusals acknowledged per space, forgotten when the warrants move.
    refused: BTreeMap<String, BTreeSet<String>>,
    /// When each (writer, space, reason) was last logged.
    logged: HashMap<(String, String, String), Instant>,
    /// The credential revocations held when the members' delegations were last proved.
    credential_revocations: usize,
    /// Per space, the claims on entries this replica does not hold yet, waiting for the record to
    /// be judged by its writer (D50).
    pending: BTreeMap<String, PendingClaims<Map>>,
    /// Claims that arrived before their entry and waited (D50).
    claims_held_pending: u64,
    /// Waiting claims judged once their entry's record arrived (D50).
    claims_judged_late: u64,
}

impl WarrantsState {
    pub(in crate::peer) fn new(config: WarrantsConfig) -> Self {
        let mut credential_hints = vec![social::HINT_KEY.to_owned()];
        for key in config.credential_hints {
            let key = key.trim().to_owned();
            if !key.is_empty() && !credential_hints.contains(&key) {
                credential_hints.push(key);
            }
        }
        // a person: grant never rides the roles hint (SPEC §7.5a draft, *The join hook*)
        let sourced = config
            .grants
            .into_iter()
            .filter(|g| !warrants::is_person_subject(&g.subject))
            .collect();
        WarrantsState {
            sourced,
            credential_hints,
            index: None,
            seen: 0,
            published: None,
            refused: BTreeMap::new(),
            logged: HashMap::new(),
            credential_revocations: 0,
            pending: BTreeMap::new(),
            claims_held_pending: 0,
            claims_judged_late: 0,
        }
    }

    /// Claims that arrived before their entry and waited, and those judged once it came (D50).
    #[cfg(test)]
    pub(in crate::peer) fn late_claims(&self) -> (u64, u64) {
        (self.claims_held_pending, self.claims_judged_late)
    }

    /// How many entries of `space` have claims waiting for their record (D50).
    #[cfg(test)]
    pub(in crate::peer) fn claims_pending(&self, space: &str) -> usize {
        self.pending.get(space).map_or(0, PendingClaims::len)
    }

    /// The index, once bound.
    pub(in crate::peer) fn index_mut(&mut self) -> Option<&mut WarrantsIndex> {
        self.index.as_mut()
    }

    /// Binds `index` directly (unit tests of the actor's warranted paths).
    #[cfg(test)]
    pub(in crate::peer) fn bind_for_test(&mut self, index: WarrantsIndex) {
        self.index = Some(index);
    }
}

/// What an act is judged as: a record or a renewal (`write`), or a claim or a completion
/// (`take`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::peer) enum Scope {
    Write,
    Take,
}

impl Scope {
    fn verb(self) -> &'static str {
        match self {
            Scope::Write => warrants::WRITE,
            Scope::Take => warrants::TAKE,
        }
    }
}

/// What a replica knows of the entry an act touches (Java `EntryFacts`).
struct Facts {
    kind: Option<String>,
    owner: Option<String>,
    tags: Map,
    /// The payload of a record of a reserved warrants kind, when inline.
    payload: Option<Vec<u8>>,
    /// The act's own time (D65, Java `EntryFacts.actMillis`): the physical part of its stamp (a
    /// merged record's `issued`, a renewal's lease stamp, a merged claim's `stamp`), or `None`
    /// for an act this replica judges as it happens.
    act_ms: Option<i64>,
}

impl Facts {
    /// The facts of a record map.
    fn of_record(record: &Map) -> Facts {
        let inline = record
            .get("payloadRef")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            && record.get("keyEpoch").is_none_or(Value::is_null);
        Facts {
            kind: record
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_owned),
            owner: record
                .get("issuer")
                .and_then(Value::as_str)
                .map(str::to_owned),
            tags: record
                .get("tags")
                .and_then(Value::as_map)
                .cloned()
                .unwrap_or_default(),
            payload: inline
                .then(|| {
                    record
                        .get("payload")
                        .and_then(Value::as_bytes)
                        .map(<[u8]>::to_vec)
                })
                .flatten(),
            act_ms: None,
        }
    }

    /// These facts for an act stamped at `stamp`, an HLC stamp text (D65); an act whose stamp
    /// does not parse is judged as it happens.
    fn at(mut self, stamp: Option<&Value>) -> Facts {
        self.act_ms = Stamp::of(stamp).map(|stamp| stamp.physical);
        self
    }
}

/// The replica's judgement of one inbound claim (Java `mergeClaim`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaimJudgement {
    /// Its holder may take the entry: it folds.
    Admitted,
    /// Refused and acknowledged until the warrants move.
    Refused,
    /// Its entry is not held yet: it waits for the record (D50).
    Pending,
}

/// A refusal: the reason, the explanation, and whether it is a forgery.
struct Refused {
    reason: String,
    explain: String,
    strikes: bool,
}

impl Actor {
    /// Builds the index once the founder is known, takes the configured grants, proves this
    /// peer's own delegations, and publishes its hint (Java `GroupWarrants.create`).
    pub(super) fn warrants_bind(&mut self) {
        let founder = self.founding.as_ref().and_then(founder_of);
        let now = self.now();
        let group = self.group.clone();
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let Some(founder) = founder else {
            return;
        };
        if state.index.is_some() {
            return;
        }
        let mut index = WarrantsIndex::new(&group, &founder);
        index.offer_hint(&state.sourced, now);
        state.index = Some(index);
        let own = self.peer_id.clone();
        let hints = self.resource_hints.clone();
        self.warrants_prove(&own, &hints);
        let held: Vec<(String, Map)> = self
            .members
            .ids()
            .into_iter()
            .filter_map(|peer| self.members.get(&peer).cloned().map(|ad| (peer, ad)))
            .collect();
        for (peer, ad) in held {
            self.warrants_member_hints(&peer, &ad);
        }
        self.warrants_republish();
        // What was refused before the index existed is judged again now.
        if let Some(state) = self.warrants.as_mut() {
            state.seen = state.seen.wrapping_sub(1);
        }
        self.warrants_after();
    }

    /// Whether a candidate is refused for lacking `wire.authz=1` (AZ-J-08): every member of a
    /// warranted group advertises it, the founder exempt.
    pub(super) fn warrants_refuses_member(&self, issuer: &str, ad: &Map) -> bool {
        if self.warrants.is_none() {
            return false;
        }
        if self.founding.as_ref().and_then(founder_of).as_deref() == Some(issuer) {
            return false;
        }
        hint_of(ad, warrants::AUTHZ_HINT) != Some(warrants::AUTHZ_HINT_VALUE)
    }

    /// A member's advertisement: its `aspace:roles` grants, and the delegations its credential
    /// hints prove (Java `GroupWarrants.onHints`).
    pub(super) fn warrants_member_hints(&mut self, peer: &str, ad: &Map) {
        let now = self.now();
        let Some(index) = self.warrants.as_mut().and_then(|w| w.index.as_mut()) else {
            return;
        };
        if let Some(value) = hint_of(ad, warrants::ROLES_HINT) {
            match warrants::read_hint(value) {
                Ok(grants) => {
                    index.offer_hint(&grants, now);
                }
                Err(error) => {
                    tracing::debug!(member = %peer, %error, "agentspaces: a roles hint does not read");
                }
            }
        }
        let hints = ad
            .get("resourceHints")
            .and_then(Value::as_map)
            .cloned()
            .unwrap_or_default();
        self.warrants_prove(peer, &hints);
        self.warrants_after();
    }

    /// Proves the delegations a peer's credential hints carry, unless the group revoked them.
    fn warrants_prove(&mut self, peer: &str, hints: &Map) {
        let now = self.now();
        let group = self.group.clone();
        let registry = &self.registry;
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let Some(index) = state.index.as_mut() else {
            return;
        };
        let founder = index.founder().to_owned();
        let proofs: Vec<_> = state
            .credential_hints
            .iter()
            .filter_map(|key| hints.get(key.as_str()).and_then(Value::as_str))
            .filter_map(|credential| {
                warrants::proven_delegation(credential, peer, &group, &founder)
            })
            .filter(|proof| !registry.join_credential_revoked(&proof.hash))
            .collect();
        index.prove_delegations(peer, proofs, now);
    }

    /// The peer revocations held: a revoked signer has no standing.
    pub(super) fn warrants_on_revocations(&mut self) {
        let now = self.now();
        let revoked: Vec<String> = self
            .registry
            .peers()
            .keys()
            .filter(|peer| self.registry.peer_revoked(peer))
            .cloned()
            .collect();
        if let Some(index) = self.warrants.as_mut().and_then(|w| w.index.as_mut()) {
            for peer in revoked {
                index.note_revoked(&peer, now);
            }
        }
        self.warrants_after();
    }

    /// The housekeeping tick: the view moves when the clock passes a grant's or a delegation's
    /// bound, and the members' delegations are proved again when a credential revocation
    /// landed.
    pub(super) fn warrants_tick(&mut self) {
        let now = self.now();
        let revocations = self.registry.credentials().len();
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let Some(index) = state.index.as_mut() else {
            return;
        };
        index.book(now);
        if state.credential_revocations != revocations {
            state.credential_revocations = revocations;
            let held: Vec<(String, Map)> = self
                .members
                .ids()
                .into_iter()
                .filter_map(|peer| {
                    self.members
                        .get(&peer)
                        .and_then(|ad| ad.get("resourceHints"))
                        .and_then(Value::as_map)
                        .cloned()
                        .map(|hints| (peer, hints))
                })
                .collect();
            for (peer, hints) in held {
                self.warrants_prove(&peer, &hints);
            }
        }
        self.warrants_after();
    }

    /// After anything that may move the warrants: when they moved, every refusal acknowledged
    /// is forgotten, so anti-entropy offers it again (AZ-J-07), and the hint is republished.
    pub(super) fn warrants_after(&mut self) {
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let Some(index) = state.index.as_ref() else {
            return;
        };
        if index.changes() == state.seen {
            return;
        }
        state.seen = index.changes();
        let refused = std::mem::take(&mut state.refused);
        for (space, lines) in refused {
            if let Some(slot) = self.spaces.get_mut(&space) {
                for line in lines {
                    slot.store.unacknowledge(&line);
                }
            }
        }
        self.warrants_republish();
        // D29: whom each closed space is served to may have moved; the turn's end runs the
        // targeted rounds ([`Actor::after_serving_moved`]).
        self.note_serving_moved();
    }

    /// Republishes this peer's `aspace:roles` hint when its grants changed (Java
    /// `GroupWarrants.republish`): at most four, within 2 KiB, peer subjects first, and only
    /// grants every member does not already read in `warrants`.
    fn warrants_republish(&mut self) {
        let now = self.now();
        let me = format!("{}/{PEER_ASKS}", self.peer_id);
        let agent_prefix = format!("{}{}/", warrants::AGENT_PREFIX, self.peer_id);
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let Some(index) = state.index.as_mut() else {
            return;
        };
        let mine = index.subjects_of(&me, now);
        let counted = index.grants(now);
        let mut grants: Vec<RoleGrant> = counted
            .iter()
            .filter(|(subject, grant)| {
                (mine.contains(subject) || subject.starts_with(&agent_prefix))
                    && !index.held_in_space(grant)
            })
            .map(|(_, grant)| grant.clone())
            .collect();
        for g in &state.sourced {
            let newest = counted
                .get(&g.subject)
                .is_none_or(|c| RoleGrant::newest_order(g, c).is_ge());
            if !grants.contains(g) && !index.held_in_space(g) && newest {
                grants.push(g.clone());
            }
        }
        let rank = |g: &RoleGrant| {
            if g.subject.starts_with(warrants::PEER_PREFIX) {
                0
            } else if g.subject.starts_with(warrants::DELEGATION_PREFIX) {
                1
            } else {
                2
            }
        };
        grants.sort_by(|a, b| rank(a).cmp(&rank(b)).then(RoleGrant::newest_order(b, a)));
        let carried = warrants::fit_hint(&grants);
        let value = if carried.is_empty() {
            None
        } else {
            warrants::hint(&carried).ok()
        };
        if value == state.published {
            return;
        }
        state.published.clone_from(&value);
        match value {
            Some(value) => {
                self.resource_hints.insert(warrants::ROLES_HINT, value);
            }
            None => {
                self.resource_hints.remove(warrants::ROLES_HINT);
            }
        }
        if self.link.is_some() || self.hub.listening {
            self.introduce();
        }
    }

    // ----------------------------------------------------------------------------- signing

    /// Writes a book or grant this peer signed into `warrants` (Java `GroupWarrants.writeBook`,
    /// `grant` and `revoke`): a book under its 365-day lease, a grant under a lease that ends at
    /// its `notAfter`. A revocation's lease reaches the latest `notAfter` this replica holds for
    /// the subject (SPEC §7.5a draft *Revocations*), so a replica that joins later never finds
    /// the revoked grant alone. A `person:` grant naming a role the counted book gives
    /// permissions is refused (SPEC §7.5a draft *Person subjects*). Answers the entry's id.
    pub(in crate::peer) fn warrants_write(
        &mut self,
        record: &WarrantsRecord,
    ) -> Result<String, PeerError> {
        let now = self.now();
        let (type_name, payload, lease) = match record {
            WarrantsRecord::Book(book) => (
                warrants::BOOK_TYPE,
                book.to_value(),
                warrants::BOOK_LEASE_MILLIS,
            ),
            WarrantsRecord::Grant(grant) => {
                let index = self
                    .warrants
                    .as_mut()
                    .and_then(|state| state.index.as_mut());
                let mut kept = grant.not_after.millis();
                if let Some(index) = index {
                    if warrants::is_person_subject(&grant.subject) {
                        refuse_permission_bearing(index, &grant.subject, &grant.roles, now)?;
                    }
                    if grant.revokes()
                        && let Some(held) = index.held_until(&grant.subject)
                    {
                        kept = kept.max(held.millis());
                    }
                }
                (
                    warrants::GRANT_TYPE,
                    grant.to_value(),
                    kept.saturating_sub(now).max(1),
                )
            }
        };
        self.write_entry(
            warrants::SPACE,
            type_name,
            &payload,
            lease,
            &Map::new(),
            None,
        )
    }

    /// Signs a grant with this peer's key and writes it into `warrants` as the subject's newest
    /// version (Java `GroupWarrants.grant`): `roles` empty revokes; `lifetime_ms` from now, at
    /// most 30 days. A revocation lives at least `lifetime_ms` and until the latest `notAfter`
    /// held for the subject, at most 30 days (SPEC §7.5a draft *Revocations*). A `person:`
    /// subject takes custom roles without permissions only. Answers the signed grant.
    pub(in crate::peer) fn warrants_grant(
        &mut self,
        subject: &str,
        roles: Vec<String>,
        lifetime_ms: i64,
    ) -> Result<RoleGrant, PeerError> {
        let now = self.now();
        let group = self.group.clone();
        let index = self
            .warrants
            .as_mut()
            .and_then(|state| state.index.as_mut())
            .ok_or_else(|| {
                PeerError::InvalidArgument("the group's warrants are not bound".to_owned())
            })?;
        if warrants::is_person_subject(subject) {
            refuse_permission_bearing(index, subject, &roles, now)?;
        }
        let version = index.grant(subject, now).map_or(0, |g| g.version) + 1;
        let book = index.book_version(now);
        let at = warrants::Instant::from_millis(now);
        let mut not_after = at.plus_millis(lifetime_ms);
        if roles.is_empty()
            && let Some(held) = index.held_until(subject)
            && held > not_after
        {
            // SPEC §7.5a draft *Revocations*: a revocation is kept until every grant it revokes
            // would have expired, at most the record's own 30-day bound (its lease reaches `held`)
            not_after = held.min(at.plus_millis(warrants::MAX_GRANT_LIFETIME_MILLIS));
        }
        let grant = RoleGrant::new(
            &group,
            subject,
            roles,
            book,
            version,
            &format!("{now}:0:{}", self.peer_id),
            at,
            not_after,
            &self.peer_id,
            self.identity.public_raw(),
            None,
        )
        .map_err(PeerError::InvalidArgument)?
        .signed(&self.identity);
        self.warrants_write(&WarrantsRecord::Grant(grant.clone()))?;
        Ok(grant)
    }

    // ----------------------------------------------------------------------------- judging

    /// Java `WarrantsAdmission.admitsEntry`: whether `agent` may perform `scope` on the entry
    /// `facts` describe in `space` now (the coarse question when `facts` is `None`). A
    /// refusal is counted and logged.
    fn warrants_judge(
        &mut self,
        agent: &str,
        space: &str,
        scope: Scope,
        facts: Option<&Facts>,
    ) -> Result<(), Refused> {
        let now = self.now();
        let Some(state) = self.warrants.as_mut() else {
            return Ok(());
        };
        let Some(index) = state.index.as_mut() else {
            // A join by GroupID before its founding: nothing can be judged, so nothing counts.
            return Err(Refused {
                reason: "no-book".to_owned(),
                explain:
                    "the group's founding has not arrived, so its warrants cannot be judged yet"
                        .to_owned(),
                strikes: false,
            });
        };
        let verb = scope.verb();
        let result = match facts {
            None => coarse(index, agent, space, scope, now),
            Some(facts) if space == warrants::SPACE => {
                admits_warrants(index, agent, scope, facts, now)
            }
            Some(facts) => {
                let own = scope == Scope::Write || facts.owner.as_deref() == Some(agent);
                let decision = index.judge_act(
                    agent,
                    verb,
                    space,
                    facts.kind.as_deref(),
                    own,
                    &facts.tags,
                    now,
                    facts.act_ms,
                );
                if decision.permitted {
                    if decision.officer && scope == Scope::Write {
                        let subject = officer_subject(index, agent, now);
                        index.refusals_mut().officer_wrote(&subject, now);
                    }
                    Ok(())
                } else {
                    Err(Refused {
                        reason: decision.reason.unwrap_or_default(),
                        explain: decision.explain,
                        strikes: false,
                    })
                }
            }
        };
        if let Err(refused) = &result {
            index.refusals_mut().refused(space, verb, &refused.reason);
            let (reason, explain) = (refused.reason.clone(), refused.explain.clone());
            self.warrants_log(agent, space, verb, &reason, &explain);
        }
        result
    }

    /// Logs a refusal once a minute per (agent, space, reason) (Java `Refusals`).
    fn warrants_log(&mut self, agent: &str, space: &str, verb: &str, reason: &str, explain: &str) {
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let key = (agent.to_owned(), space.to_owned(), reason.to_owned());
        let due = state
            .logged
            .get(&key)
            .is_none_or(|at| at.elapsed() >= LOG_EVERY);
        if due {
            if state.logged.len() >= MAX_LOG_KEYS {
                state.logged.clear();
            }
            state.logged.insert(key, Instant::now());
            tracing::info!(
                peer = %self.peer_id,
                writer = %agent,
                space,
                verb,
                reason,
                "agentspaces: warrants refused: {explain}"
            );
        }
    }

    // ------------------------------------------------------------ local reads (D29h)

    /// D29h: whether `agent` reads every entry of `space` now (Java `readsAll`): always in a
    /// legacy group, in a space that is not `closed`, and in `warrants`.
    pub(super) fn agent_reads_all(&mut self, agent: &str, space: &str) -> bool {
        let now = self.now();
        let Some(state) = self.warrants.as_mut() else {
            return true;
        };
        match state.index.as_mut() {
            Some(index) => warrants::reads_all(index, agent, space, now),
            None => space == warrants::SPACE,
        }
    }

    /// D29h: the judgement of one agent's local read of `space` (Java
    /// `ReplicatedSpace.readable`): `Ok(false)` when it reads every entry; `Ok(true)` when it
    /// reads only some, each then judged by [`Actor::agent_reads_entry`]; an error, at once,
    /// naming what it needs, when it may read no entry of the space and holds no entry of its own
    /// there (counted with verb `read` and logged as a write's refusal is). D44: an agent always
    /// reads the entries it issued itself, so one that holds an entry of its own reads those, as
    /// this replica holds them.
    pub(super) fn read_judgement(&mut self, agent: &str, space: &str) -> Result<bool, PeerError> {
        if self.agent_reads_all(agent, space) {
            return Ok(false);
        }
        let now = self.now();
        let Some(index) = self.warrants.as_mut().and_then(|w| w.index.as_mut()) else {
            return Err(not_admitted(
                agent,
                "read",
                space,
                "the group's founding has not arrived, so its warrants cannot be judged yet",
            ));
        };
        let issued = self
            .spaces
            .get(space)
            .is_some_and(|slot| slot.store.holds_live_of(agent, now));
        if issued || warrants::reads_any(index, agent, space, now) {
            return Ok(true);
        }
        let explain = warrants::explain_read(index, agent, space, now);
        let reason = index
            .judge(agent, warrants::READ, space, None, false, &Map::new(), now)
            .reason
            .unwrap_or_default();
        self.warrants_log(agent, space, warrants::READ, &reason, &explain);
        Err(not_admitted(agent, "read", space, &explain))
    }

    /// D29h, per entry (Java `admitsRead`): whether `agent` may read the entry `entry_id` of
    /// `space`: a permission of its roles covers reading its kind, or taking it, or (D44) the
    /// agent issued it.
    pub(super) fn agent_reads_entry(&mut self, agent: &str, space: &str, entry_id: &str) -> bool {
        let now = self.now();
        let (kind, own) = {
            let record = self
                .spaces
                .get(space)
                .and_then(|slot| slot.store.state(entry_id))
                .and_then(|state| state.get("record"))
                .and_then(Value::as_map);
            (
                record
                    .and_then(|r| r.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                record.and_then(|r| r.get("issuer")).and_then(Value::as_str) == Some(agent),
            )
        };
        let Some(state) = self.warrants.as_mut() else {
            return true;
        };
        match state.index.as_mut() {
            Some(index) => warrants::admits_read(index, agent, space, kind.as_deref(), own, now),
            None => space == warrants::SPACE,
        }
    }

    /// The replica's check of one inbound state that verified (Java `admitsState`): whether it
    /// may fold. A refusal on late evidence is acknowledged until the warrants move.
    pub(super) fn warrants_admit_state(&mut self, space: &str, dto: &Map) -> bool {
        if self.warrants.is_none() {
            return true;
        }
        let Some(entry_id) = records::state_entry_id(dto).map(str::to_owned) else {
            return true; // malformed: the fold refuses it
        };
        let (actor, scope, facts) = {
            let Some(slot) = self.spaces.get(space) else {
                return true;
            };
            let local = slot.store.state(&entry_id);
            let incoming = dto.get("record").and_then(Value::as_map);
            match local {
                Some(local) => {
                    let completed =
                        |state: &Map| state.get("completed").and_then(Value::as_bool) == Some(true);
                    if completed(dto) && !completed(local) {
                        let claim = slot.store.claim_of(&entry_id);
                        let holder = claim
                            .and_then(|claim| claim.get("holder"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let Some(holder) = holder else {
                            return true; // no claim to attribute it to: the fold refuses it
                        };
                        let Some(record) = local.get("record").and_then(Value::as_map) else {
                            return true;
                        };
                        // D65: a completion is judged at its claim's stamp
                        let stamp = claim.and_then(|claim| claim.get("stamp"));
                        (holder, Scope::Take, Facts::of_record(record).at(stamp))
                    } else if completed(dto) || !lease_newer(dto, local) {
                        return true; // held already, or a withdrawal: no privilege
                    } else {
                        // A renewal: the issuer must still be admitted to write, at the
                        // renewal's lease stamp (D65).
                        let Some(record) =
                            incoming.or_else(|| local.get("record").and_then(Value::as_map))
                        else {
                            return true;
                        };
                        let Some(issuer) = record.get("issuer").and_then(Value::as_str) else {
                            return true;
                        };
                        let stamp = dto.get("leaseStamp");
                        (
                            issuer.to_owned(),
                            Scope::Write,
                            Facts::of_record(record).at(stamp),
                        )
                    }
                }
                None => {
                    let Some(record) = incoming else {
                        return true; // recordless: the fold keeps it pending or refuses it
                    };
                    let Some(issuer) = record.get("issuer").and_then(Value::as_str) else {
                        return true;
                    };
                    // D65: a new entry is judged at its record's `issued` stamp
                    let stamp = record.get("issued");
                    (
                        issuer.to_owned(),
                        Scope::Write,
                        Facts::of_record(record).at(stamp),
                    )
                }
            }
        };
        match self.warrants_judge(&actor, space, scope, Some(&facts)) {
            Ok(()) => true,
            Err(refused) => {
                if refused.strikes {
                    super::bump(&mut self.counters.warrants_forged);
                } else {
                    self.acknowledge_refused_state(space, &entry_id, dto);
                    self.warrants_remember(space, serving::state_line(&entry_id, dto));
                }
                super::bump(&mut self.counters.warrants_refused);
                self.warrants_after();
                false
            }
        }
    }

    /// The replica's check of one inbound claim whose signature verified (Java `mergeClaim`):
    /// its holder needs `take` on the entry, judged by the record this replica holds or, when it
    /// holds none yet, by `arriving`, the verified record of the state folding now. With neither,
    /// the claim is not judged (D50): it waits, acknowledged like other late evidence, and is
    /// judged by the entry's real writer when the record arrives ([`Actor::warrants_take_pending`]).
    pub(super) fn warrants_admit_claim(
        &mut self,
        space: &str,
        entry_id: &str,
        signed: &Map,
        arriving: Option<&Map>,
    ) -> ClaimJudgement {
        if self.warrants.is_none() {
            return ClaimJudgement::Admitted;
        }
        let Some(holder) = signed
            .get("claim")
            .and_then(|claim| claim.get("holder"))
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return ClaimJudgement::Admitted;
        };
        let facts = self
            .spaces
            .get(space)
            .and_then(|slot| slot.store.state(entry_id))
            .and_then(|state| state.get("record"))
            .and_then(Value::as_map)
            .or(arriving)
            .map(Facts::of_record)
            // D65: a merged claim is judged at its own `stamp`
            .map(|facts| facts.at(signed.get("claim").and_then(|claim| claim.get("stamp"))));
        let Some(facts) = facts else {
            // D50: an unknown writer would make the owner's own take look like a take of
            // another's; the claim waits for the record instead.
            if let Some(state) = self.warrants.as_mut()
                && state
                    .pending
                    .entry(space.to_owned())
                    .or_default()
                    .hold(entry_id, signed.clone())
            {
                state.claims_held_pending += 1;
            }
            self.acknowledge_refused_claim(space, entry_id, signed);
            self.warrants_remember(space, serving::claim_line(entry_id, signed));
            return ClaimJudgement::Pending;
        };
        match self.warrants_judge(&holder, space, Scope::Take, Some(&facts)) {
            Ok(()) => ClaimJudgement::Admitted,
            Err(_) => {
                self.acknowledge_refused_claim(space, entry_id, signed);
                self.warrants_remember(space, serving::claim_line(entry_id, signed));
                super::bump(&mut self.counters.warrants_refused);
                ClaimJudgement::Refused
            }
        }
    }

    /// The warrants check of a displaced holder's completion (Java `noteOutbidCompletion`, SPEC
    /// §7.4 rule two): whether the holder of `displaced`, the claim the completion travelled
    /// with, may take the entry `record` describes in `space`, judged at that claim's own
    /// `stamp` (D65). A legacy group admits it. A refusal is counted and logged as any
    /// judgement's is; the completion is then no evidence, so it is neither noted nor counted.
    pub(super) fn warrants_admit_displaced_completion(
        &mut self,
        space: &str,
        displaced: &Map,
        record: &Map,
    ) -> bool {
        if self.warrants.is_none() {
            return true;
        }
        let Some(holder) = displaced
            .get("holder")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return false;
        };
        let facts = Facts::of_record(record).at(displaced.get("stamp"));
        self.warrants_judge(&holder, space, Scope::Take, Some(&facts))
            .is_ok()
    }

    /// D50: the claims that waited for the entry `dto` carries, once its record verifies here and
    /// this replica does not hold the entry yet; each one's acknowledgement is dropped, so the
    /// caller folds it judged by the record. Empty when none waits or the record does not verify.
    pub(super) fn warrants_take_pending(&mut self, space: &str, dto: &Map) -> Vec<Map> {
        let now = self.now();
        let Some(record) = dto.get("record").and_then(Value::as_map) else {
            return Vec::new();
        };
        let Some(entry_id) = record.get("entryId").and_then(Value::as_str) else {
            return Vec::new();
        };
        let waits = self
            .warrants
            .as_ref()
            .and_then(|state| state.pending.get(space))
            .is_some_and(|pending| pending.waits(entry_id));
        if !waits {
            return Vec::new();
        }
        let Some(slot) = self.spaces.get_mut(space) else {
            return Vec::new();
        };
        let verified = slot.store.state(entry_id).is_none()
            && record.get("spaceId").and_then(Value::as_str) == Some(slot.space_id.as_str())
            && dto
                .get("issuerPublicKey")
                .and_then(Value::as_bytes)
                .is_some_and(|key| {
                    records::verify_record(record, key, dto.get("agentCertificate"), now)
                });
        if !verified {
            return Vec::new();
        }
        let Some(state) = self.warrants.as_mut() else {
            return Vec::new();
        };
        let waiting = state
            .pending
            .get_mut(space)
            .map(|pending| pending.take(entry_id))
            .unwrap_or_default();
        for signed in &waiting {
            let line = serving::claim_line(entry_id, signed);
            slot.store.unacknowledge(&line);
            if let Some(lines) = state.refused.get_mut(space) {
                lines.remove(&line);
            }
        }
        state.claims_judged_late += waiting.len() as u64;
        waiting
    }

    /// Remembers a refusal acknowledged in `space`'s digest, to forget when the warrants move.
    fn warrants_remember(&mut self, space: &str, line: String) {
        let Some(state) = self.warrants.as_mut() else {
            return;
        };
        let lines = state.refused.entry(space.to_owned()).or_default();
        lines.insert(line);
        if lines.len() > MAX_REMEMBERED_REFUSALS
            && let Some(slot) = self.spaces.get(space)
        {
            lines.retain(|line| slot.store.is_acknowledged(line));
        }
    }

    /// The writer's check of a write (AZ-E-01): refused here, naming the missing permission,
    /// before anything is signed or sent. A book or grant this peer writes into `warrants`
    /// counts at once.
    pub(super) fn warrants_check_write(
        &mut self,
        agent: &str,
        space: &str,
        type_name: &str,
        payload: &Value,
        tags: &Map,
    ) -> Result<(), PeerError> {
        if self.warrants.is_none() {
            return Ok(());
        }
        let facts = Facts {
            kind: Some(type_name.to_owned()),
            owner: Some(agent.to_owned()),
            tags: tags.clone(),
            payload: (space == warrants::SPACE).then(|| cbor::encode(payload)),
            act_ms: None, // judged as it happens
        };
        let result = self.warrants_judge(agent, space, Scope::Write, Some(&facts));
        self.warrants_after();
        result.map_err(|refused| not_admitted(agent, "write", space, &refused.explain))
    }

    /// The writer's check of a take of one entry: `Ok(false)` when the agent may not take this
    /// entry (it is skipped), an error when it has no take right in the space at all.
    pub(super) fn warrants_check_take(
        &mut self,
        agent: &str,
        space: &str,
        entry_id: &str,
        operation: &str,
    ) -> Result<bool, PeerError> {
        if self.warrants.is_none() {
            return Ok(true);
        }
        let record = self
            .spaces
            .get(space)
            .and_then(|slot| slot.store.state(entry_id))
            .and_then(|state| state.get("record"))
            .and_then(Value::as_map)
            .cloned();
        if let Err(refused) = self.warrants_judge(agent, space, Scope::Take, None) {
            return Err(not_admitted(agent, operation, space, &refused.explain));
        }
        let Some(record) = record else {
            return Ok(true);
        };
        match self.warrants_judge(agent, space, Scope::Take, Some(&Facts::of_record(&record))) {
            Ok(()) => Ok(true),
            Err(_) if operation == "take" => Ok(false),
            Err(refused) => Err(not_admitted(agent, operation, space, &refused.explain)),
        }
    }

    /// The writer's check of a renewal of its own entry: a write of the entry again.
    pub(super) fn warrants_check_renew(
        &mut self,
        agent: &str,
        space: &str,
        entry_id: &str,
    ) -> Result<(), PeerError> {
        if self.warrants.is_none() {
            return Ok(());
        }
        let Some(record) = self
            .spaces
            .get(space)
            .and_then(|slot| slot.store.state(entry_id))
            .and_then(|state| state.get("record"))
            .and_then(Value::as_map)
            .cloned()
        else {
            return Ok(());
        };
        self.warrants_judge(agent, space, Scope::Write, Some(&Facts::of_record(&record)))
            .map_err(|refused| not_admitted(agent, "renew", space, &refused.explain))
    }

    /// The agent id acting: the agent's, or this peer's default agent.
    pub(super) fn warrants_actor(&self, agent: Option<&str>) -> String {
        agent.map_or_else(|| self.identity.agent(DEFAULT_AGENT_NAME), str::to_owned)
    }
}

/// The coarse question (Java `WarrantsAdmission.admits`): an officer may; in `warrants` anyone
/// may offer a signed record and only an officer takes; elsewhere the agent may when the
/// posture gives it its own entries or a role gives it any, or a role names the space for the
/// verb with a kind.
fn coarse(
    index: &mut WarrantsIndex,
    agent: &str,
    space: &str,
    scope: Scope,
    now: i64,
) -> Result<(), Refused> {
    if index.is_officer(agent, now) {
        return Ok(());
    }
    if space == warrants::SPACE {
        return if scope == Scope::Write {
            Ok(())
        } else {
            Err(Refused {
                reason: "posture".to_owned(),
                explain: format!("{} {} needs officer", scope.verb(), warrants::SPACE),
                strikes: false,
            })
        };
    }
    let verb = scope.verb();
    let none = Map::new();
    let own = index.judge(agent, verb, space, None, true, &none, now);
    if own.permitted
        || index
            .judge(agent, verb, space, None, false, &none, now)
            .permitted
    {
        return Ok(());
    }
    let named = index.book(now).cloned().is_some_and(|book| {
        index.roles(agent, now).iter().any(|role| {
            book.role(role).is_some_and(|custom| {
                custom.grants.iter().any(|p| {
                    !p.is_operation() && p.verb() == verb && warrants::covers_space(p, space)
                })
            })
        })
    });
    if named {
        return Ok(());
    }
    Err(Refused {
        reason: own.reason.unwrap_or_default(),
        explain: own.explain,
        strikes: false,
    })
}

/// A `person:` grant names custom roles only (SPEC §7.5a draft *Person subjects*; Java
/// `GroupWarrants.refusePermissionBearing`): the signer refuses a role the counted book gives
/// permissions, since a person never acts on the fabric. A built-in role is refused by the record
/// itself.
fn refuse_permission_bearing(
    index: &mut WarrantsIndex,
    subject: &str,
    roles: &[String],
    now: i64,
) -> Result<(), PeerError> {
    let Some(book) = index.book(now) else {
        return Ok(());
    };
    for role in roles {
        if let Some(custom) = book.role(role)
            && !custom.grants.is_empty()
        {
            return Err(PeerError::InvalidArgument(format!(
                "a person: grant names custom roles without permissions only; {role} carries {} \
                 permission(s) in book v{} ({subject})",
                custom.grants.len(),
                book.version
            )));
        }
    }
    Ok(())
}

/// Java `WarrantsAdmission.admitsWarrants`: a book or grant written into `warrants` counts by
/// its signer's standing and is offered to the index; anything else there needs officer.
fn admits_warrants(
    index: &mut WarrantsIndex,
    agent: &str,
    scope: Scope,
    facts: &Facts,
    now: i64,
) -> Result<(), Refused> {
    let record_kind = matches!(
        facts.kind.as_deref(),
        Some(warrants::BOOK_TYPE | warrants::GRANT_TYPE)
    );
    if scope == Scope::Write && record_kind {
        let record = facts.payload.as_deref().and_then(|payload| {
            WarrantsRecord::read(facts.kind.as_deref().unwrap_or_default(), payload)
        });
        let verdict = index.judge_record(record.as_ref(), agent, now);
        if !verdict.counts {
            return Err(Refused {
                reason: verdict.reason.unwrap_or_default(),
                explain: verdict.explain,
                strikes: verdict.strikes,
            });
        }
        match record {
            Some(WarrantsRecord::Book(book)) => {
                let _: Offer = index.offer_book(&book, now);
            }
            Some(WarrantsRecord::Grant(grant)) => {
                let _: Offer = index.offer_grant(&grant, now, true);
            }
            None => {}
        }
        if index.is_officer(agent, now) {
            let subject = officer_subject(index, agent, now);
            index.refusals_mut().officer_wrote(&subject, now);
        }
        return Ok(());
    }
    if index.is_officer(agent, now) {
        if scope == Scope::Write {
            let subject = officer_subject(index, agent, now);
            index.refusals_mut().officer_wrote(&subject, now);
        }
        return Ok(());
    }
    Err(Refused {
        reason: "posture".to_owned(),
        explain: format!(
            "{} {} needs officer: only books and grants from signers with standing are written there",
            scope.verb(),
            warrants::SPACE
        ),
        strikes: false,
    })
}

/// The subject an officer's write is counted under: its agent when the book lists the agent,
/// else its peer.
fn officer_subject(index: &mut WarrantsIndex, agent: &str, now: i64) -> String {
    let agent_subject = warrants::agent_subject(agent);
    let peer = warrants::peer_of(agent);
    if peer != index.founder() && index.officers(now).contains(&agent_subject) {
        agent_subject
    } else {
        warrants::peer_subject(peer)
    }
}

fn not_admitted(agent: &str, operation: &str, space: &str, explain: &str) -> PeerError {
    PeerError::NotAdmitted {
        agent: agent.to_owned(),
        operation: operation.to_owned(),
        space: space.to_owned(),
        explain: explain.to_owned(),
    }
}

/// A resource hint of an advertisement.
fn hint_of<'a>(ad: &'a Map, key: &str) -> Option<&'a str> {
    ad.get("resourceHints")
        .and_then(|hints| hints.get(key))
        .and_then(Value::as_str)
}

/// Whether the incoming state's lease register is newer than the held one's (a renewal).
fn lease_newer(incoming: &Map, held: &Map) -> bool {
    let stamp = |state: &Map| {
        state
            .get("leaseStamp")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    match (stamp(incoming), stamp(held)) {
        (Some(a), Some(b)) => match (
            agentspaces_wire::hlc::Stamp::parse(&a),
            agentspaces_wire::hlc::Stamp::parse(&b),
        ) {
            (Some(a), Some(b)) => a > b,
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::actor::tests::test_actor;
    use agentspaces_wire::fold::{FoldOutcome, Refusal};
    use agentspaces_wire::identity::Identity;
    use agentspaces_wire::warrants::{Posture, RoleBook};

    /// The founder's book: every space `guarded` (a member takes only its own entries), no roles.
    fn guarded_index(founder: &Identity, now: i64) -> WarrantsIndex {
        let group = "zGroup";
        let mut index = WarrantsIndex::new(group, founder.peer_id());
        let book = RoleBook::new(
            group,
            1,
            &format!("{now}:0:{}", founder.peer_id()),
            Posture::Guarded,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            founder.peer_id(),
            founder.public_raw(),
            None,
        )
        .unwrap()
        .signed(founder);
        index.offer_book(&book, now);
        index
    }

    /// The signed claim of a take of `entry_id` in `jobs` by `taker`'s default agent.
    fn take_of(taker: &mut Actor, entry_id: &str) -> Map {
        let now = taker.now();
        let holder = taker.identity.agent(DEFAULT_AGENT_NAME);
        let space_id = taker.spaces.slot("jobs").unwrap().space_id.clone();
        let stamp = taker.issuer_stamp(&holder, now).unwrap();
        let claim = records::take_claim(entry_id, &space_id, 1, &stamp, &holder, 0.0, now + 60_000);
        records::signed_claim(&claim, &taker.identity, None).unwrap()
    }

    /// Takes heard before their entry (SPEC §7.5a): a replica hears two takes of an entry before
    /// the entry, as an anti-entropy batch after a partition brings them (claims before states).
    /// Neither is judged while the entry is unknown: both wait, acknowledged. When the record
    /// arrives each is judged by the entry's real writer: the owner's take of its own entry lands
    /// in the guarded space, and a stranger's take of the same entry is still refused, counted and
    /// acknowledged, never counted forged. Before D50 the owner's take was judged as a take of
    /// another's entry, refused, and acknowledged, so it did not land.
    #[tokio::test]
    async fn an_owners_take_heard_before_its_entry_lands_once_the_entry_arrives_and_a_strangers_is_refused()
     {
        let founder = Identity::generate().unwrap();
        let (mut replica, ..) = test_actor();
        let (mut owner, ..) = test_actor();
        let (mut stranger, ..) = test_actor();
        let now = replica.now();
        let mut state = WarrantsState::new(WarrantsConfig::new());
        state.bind_for_test(guarded_index(&founder, now));
        replica.warrants = Some(state);
        for actor in [&mut replica, &mut owner, &mut stranger] {
            assert!(actor.spaces.slot("jobs").is_some());
        }
        let written = owner
            .prepare_write(
                "jobs",
                "TaskEntry",
                &Value::from("o's job"),
                3_600_000,
                &Map::new(),
                None,
            )
            .unwrap();
        let entry_id = written.entry_id.clone();
        let owners = take_of(&mut owner, &entry_id);
        let strangers = take_of(&mut stranger, &entry_id);

        // the takes come first: neither is judged, both wait, acknowledged
        for signed in [&strangers, &owners] {
            assert_eq!(
                replica.fold_claim("jobs", &entry_id, signed),
                Some(FoldOutcome::Refused(Refusal::Unadmitted))
            );
            assert!(
                replica
                    .spaces
                    .get("jobs")
                    .unwrap()
                    .store
                    .is_acknowledged(&serving::claim_line(&entry_id, signed)),
                "a waiting take is acknowledged, so partners stop re-offering it"
            );
        }
        let pending = |actor: &Actor| actor.warrants.as_ref().unwrap().claims_pending("jobs");
        assert_eq!(pending(&replica), 1);
        assert_eq!(
            replica.counters.warrants_refused, 0,
            "a waiting take is no refusal"
        );

        // the entry arrives: each take is judged by its real writer
        assert_eq!(
            replica.fold_state("jobs", &written.state),
            Some(FoldOutcome::Applied)
        );
        let held = replica
            .spaces
            .get("jobs")
            .unwrap()
            .store
            .claim_of(&entry_id)
            .and_then(|claim| claim.get("holder"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        assert_eq!(
            held,
            Some(owner.identity.agent(DEFAULT_AGENT_NAME)),
            "the owner's take landed"
        );
        assert_eq!(pending(&replica), 0, "nothing still waits");
        assert_eq!(replica.warrants.as_ref().unwrap().late_claims(), (2, 2));
        assert_eq!(
            replica.counters.warrants_refused, 1,
            "the stranger's take is refused and counted"
        );
        assert_eq!(
            replica.counters.warrants_forged, 0,
            "a refused take is no forgery"
        );
        let store = &replica.spaces.get("jobs").unwrap().store;
        assert!(store.is_acknowledged(&serving::claim_line(&entry_id, &strangers)));
        assert!(!store.is_acknowledged(&serving::claim_line(&entry_id, &owners)));
    }

    /// A grant from the founder to `subject`, live from `not_before` to `not_after`.
    fn grant_of(
        founder: &Identity,
        subject: &str,
        roles: &[&str],
        version: i64,
        not_before: i64,
        not_after: i64,
    ) -> RoleGrant {
        RoleGrant::new(
            "zGroup",
            subject,
            roles.iter().map(|r| (*r).to_owned()).collect(),
            1,
            version,
            &format!("{}:{version}:{}", not_before.max(0), founder.peer_id()),
            warrants::Instant::from_millis(not_before),
            warrants::Instant::from_millis(not_after),
            founder.peer_id(),
            founder.public_raw(),
            None,
        )
        .unwrap()
        .signed(founder)
    }

    /// An act's own time (SPEC §7.5a): `jobs` is `closed` and a `writer` writes and
    /// takes in it. The founder ends the owner's `writer` grant at `end` by writing it again with
    /// `notAfter` = `end`. A replica that hears the owner's work only after `end` still merges
    /// the entries and the take stamped before `end`, judged at the record's `issued` and the
    /// claim's `stamp`, and refuses those stamped after it. A revocation (a grant that names no
    /// role) then counts for no act: an entry stamped while the grant was live is refused too.
    #[tokio::test]
    async fn an_ended_grant_counts_for_acts_stamped_before_its_end_and_a_revocation_for_none() {
        use crate::clock::ManualClock;
        use agentspaces_wire::warrants::{CustomRole, Permission, SpaceRule};
        use std::sync::Arc;

        const T0: i64 = 1_900_000_000_000;
        const HOUR: i64 = 3_600_000;
        const DAY: i64 = 24 * HOUR;
        let founder = Identity::generate().unwrap();
        let (mut replica, ..) = test_actor();
        let (mut owner, ..) = test_actor();
        let replica_clock = ManualClock::new(T0 + 4 * HOUR);
        replica.clock = Arc::new(replica_clock.clone());
        let owner_clock = ManualClock::new(T0 + HOUR);
        owner.clock = Arc::new(owner_clock.clone());
        for actor in [&mut replica, &mut owner] {
            assert!(actor.spaces.slot("jobs").is_some());
        }

        let book = RoleBook::new(
            "zGroup",
            1,
            &format!("{T0}:0:{}", founder.peer_id()),
            Posture::Closed,
            Vec::new(),
            vec![(
                "writer".to_owned(),
                CustomRole::new(
                    "Writes and takes jobs",
                    vec![
                        Permission::parse("write jobs").unwrap(),
                        Permission::parse("take jobs any").unwrap(),
                    ],
                )
                .unwrap(),
            )],
            vec![(
                "jobs".to_owned(),
                SpaceRule::new(Posture::Closed, None).unwrap(),
            )],
            None,
            founder.peer_id(),
            founder.public_raw(),
            None,
        )
        .unwrap()
        .signed(&founder);
        let subject = warrants::peer_subject(owner.identity.peer_id());
        let end = T0 + 2 * HOUR;
        let mut index = WarrantsIndex::new("zGroup", founder.peer_id());
        index.offer_book(&book, T0);
        index.offer_grant(
            &grant_of(&founder, &subject, &["writer"], 1, T0 - DAY, T0 + 6 * DAY),
            T0,
            true,
        );
        // GroupWarrants.end: the same roles again, from 30 days before the end until the end
        index.offer_grant(
            &grant_of(
                &founder,
                &subject,
                &["writer"],
                2,
                end - warrants::MAX_GRANT_LIFETIME_MILLIS,
                end,
            ),
            T0,
            true,
        );
        let mut state = WarrantsState::new(WarrantsConfig::new());
        state.bind_for_test(index);
        replica.warrants = Some(state);

        // a take held for a day, so it is still live when the replica hears it
        let take = |taker: &mut Actor, entry_id: &str| {
            let now = taker.now();
            let holder = taker.identity.agent(DEFAULT_AGENT_NAME);
            let space_id = taker.spaces.slot("jobs").unwrap().space_id.clone();
            let stamp = taker.issuer_stamp(&holder, now).unwrap();
            let claim =
                records::take_claim(entry_id, &space_id, 1, &stamp, &holder, 0.0, now + DAY);
            records::signed_claim(&claim, &taker.identity, None).unwrap()
        };
        let write = |owner: &mut Actor, what: &str| {
            owner
                .prepare_write(
                    "jobs",
                    "TaskEntry",
                    &Value::from(what),
                    DAY,
                    &Map::new(),
                    None,
                )
                .unwrap()
        };
        // stamped while the owner held the role
        let before = write(&mut owner, "before the end");
        let held = write(&mut owner, "taken before the end");
        let later = write(&mut owner, "judged after a revocation");
        let take_before = take(&mut owner, &held.entry_id);
        // stamped after the grant ended
        owner_clock.set(T0 + 3 * HOUR);
        let after = write(&mut owner, "after the end");
        let take_after = take(&mut owner, &before.entry_id);

        let refused = |replica: &Actor| replica.counters.warrants_refused;
        assert_eq!(
            replica.fold_state("jobs", &before.state),
            Some(FoldOutcome::Applied),
            "an entry written before the end merges after it"
        );
        assert_eq!(
            replica.fold_state("jobs", &held.state),
            Some(FoldOutcome::Applied)
        );
        assert_eq!(
            replica.fold_claim("jobs", &held.entry_id, &take_before),
            Some(FoldOutcome::Applied),
            "a take stamped before the end merges after it"
        );
        assert_eq!(refused(&replica), 0);
        assert_eq!(
            replica.fold_state("jobs", &after.state),
            Some(FoldOutcome::Refused(Refusal::Unadmitted)),
            "an entry stamped after the end is refused"
        );
        assert_eq!(
            replica.fold_claim("jobs", &before.entry_id, &take_after),
            Some(FoldOutcome::Refused(Refusal::Unadmitted)),
            "a take stamped after the end is refused"
        );
        assert_eq!(refused(&replica), 2);
        assert_eq!(
            replica.counters.warrants_forged, 0,
            "late evidence, no forgery"
        );

        // a revocation counts for no act, whenever stamped
        let now = replica.now();
        let index = replica.warrants.as_mut().unwrap().index_mut().unwrap();
        index.offer_grant(
            &grant_of(
                &founder,
                &subject,
                &[],
                3,
                T0 + 3 * HOUR,
                T0 + 3 * HOUR + DAY,
            ),
            now,
            true,
        );
        assert_eq!(
            replica.fold_state("jobs", &later.state),
            Some(FoldOutcome::Refused(Refusal::Unadmitted)),
            "after a revocation an entry stamped while the grant was live is refused"
        );
        assert_eq!(refused(&replica), 3);
    }

    const T0: i64 = 1_900_000_000_000;
    const DAY: i64 = 24 * 3_600_000;

    /// A founder actor on a pinned clock at `T0`, bound to an index rooted at itself whose book
    /// defines `analyst` (no permission) and `worker` (takes jobs), with `config`'s grants.
    fn person_founder(config: WarrantsConfig) -> (Actor, crate::clock::ManualClock, RoleBook) {
        use crate::clock::ManualClock;
        use agentspaces_wire::warrants::{CustomRole, Permission, SpaceRule};
        let (mut founder, ..) = test_actor();
        let clock = ManualClock::new(T0);
        founder.clock = std::sync::Arc::new(clock.clone());
        let book = RoleBook::new(
            "zGroup",
            1,
            &format!("{T0}:0:{}", founder.peer_id),
            Posture::Guarded,
            Vec::new(),
            vec![
                (
                    "analyst".to_owned(),
                    CustomRole::new("Acknowledges alerts", Vec::new()).unwrap(),
                ),
                (
                    "worker".to_owned(),
                    CustomRole::new(
                        "Takes jobs",
                        vec![Permission::parse("take jobs any").unwrap()],
                    )
                    .unwrap(),
                ),
            ],
            vec![(
                "jobs".to_owned(),
                SpaceRule::new(Posture::Guarded, None).unwrap(),
            )],
            None,
            founder.identity.peer_id(),
            founder.identity.public_raw(),
            None,
        )
        .unwrap()
        .signed(&founder.identity);
        let mut index = WarrantsIndex::new("zGroup", founder.identity.peer_id());
        index.offer_book(&book, T0);
        let mut state = WarrantsState::new(config);
        state.bind_for_test(index);
        founder.warrants = Some(state);
        (founder, clock, book)
    }

    /// SPEC §7.5a draft *Person subjects* (Java `WarrantedSpaceTest
    /// .aPersonGrantIsWrittenRenewedAndLookedUpButNeverHinted`): the signer writes a `person:`
    /// grant naming a custom role without permission and refuses one naming a role the book gives
    /// permissions; the grant is looked up, and neither the advertised `aspace:roles` hint nor the
    /// starting one carries a configured person grant.
    #[tokio::test]
    async fn a_person_grant_is_written_and_looked_up_but_never_hinted() {
        let other = Identity::generate().unwrap();
        let signer = Identity::generate().unwrap();
        let grant_from = |subject: &str| {
            RoleGrant::new(
                "zGroup",
                subject,
                vec!["analyst".to_owned()],
                1,
                1,
                &format!("{T0}:0:{}", signer.peer_id()),
                warrants::Instant::from_millis(T0),
                warrants::Instant::from_millis(T0 + DAY),
                signer.peer_id(),
                signer.public_raw(),
                None,
            )
            .unwrap()
            .signed(&signer)
        };
        let ana = warrants::person_subject("https://idp.example.org", "ana").unwrap();
        let peer_grant = grant_from(&warrants::peer_subject(other.peer_id()));
        let mut config = WarrantsConfig::new();
        config.grants = vec![grant_from(&ana), peer_grant.clone()];
        let mut started = Map::new();
        super::super::with_warrants_hints(&mut started, &config);
        let (mut founder, ..) = person_founder(config);
        founder.warrants_republish();
        for (which, hints) in [
            ("starting", &started),
            ("advertised", &founder.resource_hints),
        ] {
            let value = hints
                .get(warrants::ROLES_HINT)
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("the {which} hint carries the peer grant"));
            assert_eq!(
                warrants::read_hint(value).unwrap(),
                std::slice::from_ref(&peer_grant),
                "the {which} hint carries no person grant"
            );
        }

        let written = founder
            .warrants_grant(&ana, vec!["analyst".to_owned()], DAY)
            .expect("a custom role without permission");
        assert_eq!(written.subject, ana);
        let looked_up = founder
            .with_warrants(|index, now| index.person_roles(&ana, now).unwrap())
            .unwrap();
        assert_eq!(looked_up.into_iter().collect::<Vec<_>>(), ["analyst"]);
        let refused = founder
            .warrants_grant(&ana, vec!["worker".to_owned()], DAY)
            .expect_err("a role that carries permissions");
        assert!(
            refused
                .to_string()
                .contains("custom roles without permissions"),
            "{refused}"
        );
        assert!(
            founder
                .warrants_grant(&ana, vec!["member".to_owned()], DAY)
                .is_err(),
            "a built-in role"
        );
    }

    /// SPEC §7.5a draft *Revocations* (Java `WarrantedSpaceTest
    /// .aRevocationIsKeptUntilTheRevokedGrantWouldHaveExpired`): a revocation's `notAfter` and its
    /// entry's lease reach the latest `notAfter` held for the subject, so a fresh replica fed only
    /// the entries whose lease is still live counts the revocation at day 29 and holds neither the
    /// 30-day grant nor its revocation at day 31. A short grant's revocation lives 7 days.
    #[tokio::test]
    async fn a_revocation_is_kept_until_the_revoked_grant_would_have_expired() {
        let (mut founder, clock, _) = person_founder(WarrantsConfig::new());
        let ana = warrants::person_subject("https://idp.example.org", "ana").unwrap();
        let other = warrants::peer_subject(Identity::generate().unwrap().peer_id());
        let subjects = [ana.clone(), other];
        let analyst = || vec!["analyst".to_owned()];
        let grants: Vec<RoleGrant> = subjects
            .iter()
            .map(|s| {
                founder
                    .warrants_grant(s, analyst(), warrants::MAX_GRANT_LIFETIME_MILLIS)
                    .unwrap()
            })
            .collect();
        clock.advance(60_000);
        for (subject, grant) in subjects.iter().zip(&grants) {
            let revocation = founder
                .warrants_grant(subject, Vec::new(), warrants::DEFAULT_GRANT_LIFETIME_MILLIS)
                .unwrap();
            assert!(revocation.revokes());
            assert!(
                revocation.not_after >= grant.not_after,
                "it lives as long as the grant it revokes"
            );
            assert!(
                revocation.not_after
                    <= revocation
                        .not_before
                        .plus_millis(warrants::MAX_GRANT_LIFETIME_MILLIS)
            );
        }
        let short = warrants::peer_subject(Identity::generate().unwrap().peer_id());
        founder.warrants_grant(&short, analyst(), DAY).unwrap();
        let revoked = founder
            .warrants_grant(&short, Vec::new(), warrants::DEFAULT_GRANT_LIFETIME_MILLIS)
            .unwrap();
        assert_eq!(
            revoked.not_after.millis() - founder.now(),
            warrants::DEFAULT_GRANT_LIFETIME_MILLIS,
            "at least 7 days"
        );

        let fresh = |founder: &Actor, at: i64| {
            let mut replica = WarrantsIndex::new("zGroup", founder.identity.peer_id());
            for state in founder.space_states(warrants::SPACE) {
                let expires = state
                    .get("leaseValue")
                    .and_then(|lease| lease.get("expiresAtMillis"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let record = state.get("record").and_then(Value::as_map).unwrap();
                let kind = record.get("type").and_then(Value::as_str).unwrap();
                let payload = record.get("payload").and_then(Value::as_bytes).unwrap();
                if expires > at {
                    match WarrantsRecord::read(kind, payload) {
                        Some(WarrantsRecord::Book(book)) => {
                            replica.offer_book(&book, at);
                        }
                        Some(WarrantsRecord::Grant(grant)) => {
                            replica.offer_grant(&grant, at, true);
                        }
                        None => panic!("a warrants record"),
                    }
                }
            }
            replica
        };
        let day29 = T0 + 29 * DAY;
        let mut replica = fresh(&founder, day29);
        for subject in &subjects {
            assert!(
                replica.grant(subject, day29).is_some_and(|g| g.revokes()),
                "day 29: the fresh replica counts the revocation of {subject}"
            );
        }
        assert!(replica.person_roles(&ana, day29).unwrap().is_empty());
        let day31 = T0 + 31 * DAY;
        let mut replica = fresh(&founder, day31);
        for subject in &subjects {
            assert!(
                replica.grant(subject, day31).is_none(),
                "day 31: both lapsed for {subject}"
            );
        }
    }
}
