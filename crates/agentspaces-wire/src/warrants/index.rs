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

//! One replica's warrants of one group, a port of Java `WarrantsIndex` (and the counters of
//! `Refusals`): every verified book and grant it was offered, from the `warrants` space and from
//! members' `aspace:roles` hints, compiled into one view (the newest counted book, the newest
//! counted grant per subject, the standing of every signer rooted at the founder), and the
//! judgements read from that view.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::cbor::Map;

use super::permission::{ANY, EVERY_SPACE, OWN, Permission, READ, TAKE, WRITE};
use super::records::{Instant, RoleBook, RoleGrant};
use super::{
    BOOK_TYPE, CREDENTIAL_TYPE, GRANT_TYPE, MAX_CHAIN, MAX_DRIFT_MILLIS, PEER_PREFIX, Posture,
    Role, SPACE, Standing, agent_subject, book_refusal_after, counts_for, grant_refusal,
    is_peer_subject, is_person_subject, names_signer, peer_of, peer_subject, person_role,
    replace_refusal,
};

/// The most subjects the index holds grants for (AZ-J-10).
pub const MAX_SUBJECTS: usize = 4096;
/// The most grants kept per subject and signer: the newest of them.
pub const MAX_PER_ISSUER: usize = 4;
/// The most books kept per signer.
pub const MAX_BOOKS_PER_ISSUER: usize = 4;
/// The most signers whose books the index keeps.
pub const MAX_BOOK_ISSUERS: usize = 64;
/// The rounds of the standing fixed point before the fail-closed intersection.
const MAX_ROUNDS: usize = 2 * MAX_CHAIN + 4;
/// The local name an authorizer judges a bare peer under: its peer and delegation subjects.
pub const PEER_ASKS: &str = "*";

/// What one offer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Added; the view may have moved.
    Added,
    /// Already held.
    Known,
    /// Not a valid record of this group: bad signature, other group.
    Invalid,
    /// Over a bound of the index: counted and dropped.
    Bound,
}

/// A decision about one act of one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Whether the act counts.
    pub permitted: bool,
    /// The refusal reason (`stamp`, `standing`, `expired`, `no-book`, `late-book`, `others`,
    /// `kind`, `no-grant`, `posture`), or `None` when permitted.
    pub reason: Option<String>,
    /// The explanation: the posture, the roles checked and why.
    pub explain: String,
    /// Whether the agent acted as an officer.
    pub officer: bool,
}

/// The verdict on one book or grant written into the `warrants` space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordVerdict {
    /// Whether it is admitted.
    pub counts: bool,
    /// The refusal reason, or `None`.
    pub reason: Option<String>,
    /// Whether the refusal is witnessed misbehaviour (a forgery), not late evidence.
    pub strikes: bool,
    /// The explanation.
    pub explain: String,
}

/// The standing of one signer: its role and its distance from the founder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerStanding {
    /// The standing.
    pub standing: Standing,
    /// Grants between the founder and the signer.
    pub depth: usize,
}

/// One delegation a peer proved (AZ-J-09, D25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedDelegation {
    /// The `delegation:<hash>` subject.
    pub subject: String,
    /// The delegation's SHA-256 (what a `JOIN_CREDENTIAL` revocation names).
    pub hash: [u8; 32],
    /// The delegation's expiry, epoch milliseconds.
    pub not_after_ms: i64,
    /// The signer's raw key as lower-case hex, or `None` when the founder signed it.
    pub signer_key_hex: Option<String>,
}

impl ProvedDelegation {
    /// Whether it proves its subject at an instant under a book: live, and signed by the founder
    /// or a key the book trusts.
    pub fn proves_at(&self, now_ms: i64, book: Option<&RoleBook>) -> bool {
        now_ms < self.not_after_ms
            && match &self.signer_key_hex {
                None => true,
                Some(key) => book.is_some_and(|book| book.trusts_delegation_key(key)),
            }
    }
}

/// The refusal and officer counters of one group (Java `Refusals`, AZ-E-07, E-14).
#[derive(Debug, Clone, Default)]
pub struct Refusals {
    counts: BTreeMap<(String, String, String), u64>,
    officer_writes: BTreeMap<String, (u64, i64)>,
}

impl Refusals {
    /// Counts one refusal.
    pub fn refused(&mut self, space: &str, verb: &str, reason: &str) {
        *self
            .counts
            .entry((space.to_owned(), verb.to_owned(), reason.to_owned()))
            .or_default() += 1;
    }

    /// Counts one write by an officer.
    pub fn officer_wrote(&mut self, subject: &str, now_ms: i64) {
        let held = self.officer_writes.entry(subject.to_owned()).or_default();
        held.0 += 1;
        held.1 = now_ms;
    }

    /// The refusals by space, verb and reason.
    pub fn counts(&self) -> &BTreeMap<(String, String, String), u64> {
        &self.counts
    }

    /// The refusals of one reason, every space and verb.
    pub fn of_reason(&self, reason: &str) -> u64 {
        self.counts
            .iter()
            .filter(|((_, _, r), _)| r == reason)
            .map(|(_, n)| n)
            .sum()
    }

    /// Every refusal counted.
    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }

    /// Officer writes by subject: how many, and when the last was.
    pub fn officer_writes(&self) -> &BTreeMap<String, (u64, i64)> {
        &self.officer_writes
    }
}

#[derive(Debug, Clone, PartialEq)]
struct View {
    book: Option<RoleBook>,
    standing: BTreeMap<String, SignerStanding>,
    newest: BTreeMap<String, RoleGrant>,
    lapsed_newer: BTreeMap<String, RoleGrant>,
    officers: BTreeSet<String>,
    live_delegations: BTreeMap<String, BTreeSet<String>>,
    valid_from: i64,
    valid_until: i64,
    contested: bool,
}

/// The warrants one replica holds for one warranted group. See the [module docs](super).
#[derive(Debug, Clone)]
pub struct WarrantsIndex {
    group: String,
    founder: String,
    revoked: BTreeSet<String>,
    books: BTreeMap<String, Vec<RoleBook>>,
    grants: BTreeMap<String, BTreeMap<String, Vec<RoleGrant>>>,
    delegations: BTreeMap<String, BTreeMap<String, ProvedDelegation>>,
    space_held: HashSet<Vec<u8>>,
    view: View,
    dirty: bool,
    generation: u64,
    changes: u64,
    bound_hits: u64,
    compiles: u64,
    refusals: Refusals,
    /// The per-peer serving answers of the view they were computed under (D29): the compile
    /// they belong to and the answers by `verb\0space\0peer`, dropped when the view moves.
    peer_answers: (u64, HashMap<String, bool>),
}

/// The most per-peer serving answers kept for one view (Java `PEER_ANSWERS_MAX`); past it an
/// answer is computed afresh each time.
pub const PEER_ANSWERS_MAX: usize = 65_536;

impl WarrantsIndex {
    /// An empty index for `group`, whose founder roots every right.
    pub fn new(group: &str, founder: &str) -> Self {
        let mut standing = BTreeMap::new();
        standing.insert(
            founder.to_owned(),
            SignerStanding {
                standing: Standing::Founder,
                depth: 0,
            },
        );
        WarrantsIndex {
            group: group.to_owned(),
            founder: founder.to_owned(),
            revoked: BTreeSet::new(),
            books: BTreeMap::new(),
            grants: BTreeMap::new(),
            delegations: BTreeMap::new(),
            space_held: HashSet::new(),
            view: View {
                book: None,
                standing,
                newest: BTreeMap::new(),
                lapsed_newer: BTreeMap::new(),
                officers: BTreeSet::new(),
                live_delegations: BTreeMap::new(),
                valid_from: i64::MIN,
                valid_until: i64::MIN,
                contested: false,
            },
            dirty: true,
            generation: 0,
            changes: 0,
            bound_hits: 0,
            compiles: 0,
            refusals: Refusals::default(),
            peer_answers: (0, HashMap::new()),
        }
    }

    /// The group.
    pub fn group(&self) -> &str {
        &self.group
    }

    /// The founder, the root of standing.
    pub fn founder(&self) -> &str {
        &self.founder
    }

    /// The refusal and officer counters.
    pub fn refusals(&self) -> &Refusals {
        &self.refusals
    }

    /// The counters, to count into.
    pub fn refusals_mut(&mut self) -> &mut Refusals {
        &mut self.refusals
    }

    /// A number that moves whenever the view moves (a book or grant counts, a signer gains or
    /// loses standing, a grant starts or stops being live, a peer proves a delegation), or a
    /// hinted grant is read from the space: Java fires the index's listeners at these moments.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// How many offers a bound refused.
    pub fn bound_hits(&self) -> u64 {
        self.bound_hits
    }

    /// How many times the view was compiled.
    pub fn compiles(&self) -> u64 {
        self.compiles
    }

    /// How many subjects the index holds grants for.
    pub fn subject_count(&self) -> usize {
        self.grants.len()
    }

    /// Marks a peer the group revoked: a revoked signer has no standing.
    pub fn note_revoked(&mut self, peer: &str, now_ms: i64) {
        if self.revoked.insert(peer.to_owned()) {
            self.dirty = true;
            self.refresh(now_ms);
        }
    }

    // ------------------------------------------------------------------------------- offers

    /// Offers a book: kept when it verifies and names this group.
    pub fn offer_book(&mut self, book: &RoleBook, now_ms: i64) -> Offer {
        if book.group != self.group || !book.verifies() {
            return Offer::Invalid;
        }
        if !self.books.contains_key(&book.issuer) && self.books.len() >= MAX_BOOK_ISSUERS {
            self.bound_hits += 1;
            return Offer::Bound;
        }
        let held = self.books.entry(book.issuer.clone()).or_default();
        if held.contains(book) {
            return Offer::Known;
        }
        held.push(book.clone());
        held.sort_by(RoleBook::newest_order);
        if held.len() > MAX_BOOKS_PER_ISSUER {
            held.remove(0);
        }
        let result = if held.contains(book) {
            Offer::Added
        } else {
            Offer::Known
        };
        self.dirty = true;
        self.refresh(now_ms);
        result
    }

    /// Offers a grant: kept when it verifies and names this group. `in_space` says it was read
    /// from the `warrants` space, where every member reads it, so its grantee need not carry it
    /// in its hint.
    pub fn offer_grant(&mut self, grant: &RoleGrant, now_ms: i64, in_space: bool) -> Offer {
        let result = self.add(grant);
        if in_space && matches!(result, Offer::Added | Offer::Known) {
            if self.space_held.len() >= MAX_SUBJECTS * MAX_PER_ISSUER {
                self.space_held.clear();
            }
            let newly = self.space_held.insert(grant.encode());
            if newly && result == Offer::Known {
                // a hinted grant now read from the space: its grantee may drop it from the hint
                self.changes = self.changes.wrapping_add(1);
            }
        }
        if result == Offer::Added {
            self.refresh(now_ms);
        }
        result
    }

    /// Whether this replica holds the grant as an entry of the `warrants` space.
    pub fn held_in_space(&self, grant: &RoleGrant) -> bool {
        self.space_held.contains(&grant.encode())
    }

    /// Offers the grants of a member's `aspace:roles` hint; how many were added.
    pub fn offer_hint(&mut self, grants: &[RoleGrant], now_ms: i64) -> usize {
        let added = grants
            .iter()
            .filter(|grant| self.add(grant) == Offer::Added)
            .count();
        if added > 0 {
            self.refresh(now_ms);
        }
        added
    }

    fn add(&mut self, grant: &RoleGrant) -> Offer {
        if grant.group != self.group || !grant.verifies() {
            return Offer::Invalid;
        }
        if !self.grants.contains_key(&grant.subject)
            && self.grants.len() >= MAX_SUBJECTS
            && !self.forget_one_unstood()
        {
            self.bound_hits += 1;
            return Offer::Bound;
        }
        let held = self
            .grants
            .entry(grant.subject.clone())
            .or_default()
            .entry(grant.issuer.clone())
            .or_default();
        if held.contains(grant) {
            return Offer::Known;
        }
        held.push(grant.clone());
        held.sort_by(RoleGrant::newest_order);
        if held.len() > MAX_PER_ISSUER {
            held.remove(0);
        }
        if !held.contains(grant) {
            return Offer::Known;
        }
        self.dirty = true;
        Offer::Added
    }

    /// At the subject bound, forgets one subject no signer with standing has named.
    fn forget_one_unstood(&mut self) -> bool {
        let standing = &self.view.standing;
        let unstood = self.grants.iter().find_map(|(subject, by_signer)| {
            (!by_signer.keys().any(|signer| standing.contains_key(signer))).then(|| subject.clone())
        });
        match unstood {
            Some(subject) => {
                self.grants.remove(&subject);
                true
            }
            None => false,
        }
    }

    /// Records the delegations a peer proved, replacing what it proved before (AZ-J-09, D25).
    pub fn prove_delegations(&mut self, peer: &str, proofs: Vec<ProvedDelegation>, now_ms: i64) {
        let mut next: BTreeMap<String, ProvedDelegation> = BTreeMap::new();
        for p in proofs {
            let replace = match next.get(&p.subject) {
                None => true,
                Some(held) => {
                    (held.signer_key_hex.is_some() && p.signer_key_hex.is_none())
                        || (held.signer_key_hex == p.signer_key_hex
                            && p.not_after_ms > held.not_after_ms)
                }
            };
            if replace {
                next.insert(p.subject.clone(), p);
            }
        }
        let before = self.delegations.get(peer).cloned().unwrap_or_default();
        if before == next {
            return;
        }
        if next.is_empty() {
            self.delegations.remove(peer);
        } else {
            self.delegations.insert(peer.to_owned(), next);
        }
        self.dirty = true;
        self.refresh(now_ms);
    }

    /// The delegation subjects a peer proved that prove now.
    pub fn delegations_of(&mut self, peer: &str, now_ms: i64) -> BTreeSet<String> {
        self.refresh(now_ms);
        self.live_delegations(peer, now_ms, self.view.book.as_ref())
    }

    fn live_delegations(
        &self,
        peer: &str,
        now_ms: i64,
        book: Option<&RoleBook>,
    ) -> BTreeSet<String> {
        self.delegations
            .get(peer)
            .map(|proved| {
                proved
                    .iter()
                    .filter(|(_, p)| p.proves_at(now_ms, book))
                    .map(|(subject, _)| subject.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn expired_delegations(&self, peer: &str, now_ms: i64) -> BTreeSet<String> {
        self.delegations
            .get(peer)
            .map(|proved| {
                proved
                    .iter()
                    .filter(|(_, p)| now_ms >= p.not_after_ms)
                    .map(|(subject, _)| subject.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn untrusted_delegations(
        &self,
        peer: &str,
        now_ms: i64,
        book: Option<&RoleBook>,
    ) -> BTreeSet<String> {
        self.delegations
            .get(peer)
            .map(|proved| {
                proved
                    .iter()
                    .filter(|(_, p)| now_ms < p.not_after_ms && !p.proves_at(now_ms, book))
                    .map(|(subject, _)| subject.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------------------- the view

    /// Recompiles the view when an offer moved it or the clock passed one of its bounds.
    fn refresh(&mut self, now_ms: i64) {
        if !self.dirty && now_ms >= self.view.valid_from && now_ms < self.view.valid_until {
            return;
        }
        let after = self.compile(now_ms);
        self.dirty = false;
        let moved = self.view.book != after.book
            || self.view.standing != after.standing
            || self.view.newest != after.newest
            || self.view.officers != after.officers
            || self.view.live_delegations != after.live_delegations;
        self.view = after;
        if moved {
            self.changes = self.changes.wrapping_add(1);
        }
    }

    fn compile(&mut self, now: i64) -> View {
        self.compiles += 1;
        let founder_standing = SignerStanding {
            standing: Standing::Founder,
            depth: 0,
        };
        let mut standing: BTreeMap<String, SignerStanding> =
            [(self.founder.clone(), founder_standing)]
                .into_iter()
                .collect();
        let mut previous: Option<BTreeMap<String, SignerStanding>> = None;
        let mut book = None;
        let mut newest = BTreeMap::new();
        let mut converged = false;
        for _ in 0..MAX_ROUNDS {
            book = self.select_book(&standing);
            newest = self.newest_grants(&standing);
            let next = self.derive_standing(book.as_ref(), &newest, now);
            if next == standing {
                converged = true;
                break;
            }
            previous = Some(std::mem::replace(&mut standing, next));
        }
        let mut contested = false;
        if !converged {
            // Two signers revoking each other in a loop: only what both of the last two rounds
            // agree on counts (fail closed).
            let mut agreed: BTreeMap<String, SignerStanding> = standing
                .iter()
                .filter(|(peer, s)| previous.as_ref().and_then(|p| p.get(*peer)) == Some(*s))
                .map(|(peer, s)| (peer.clone(), *s))
                .collect();
            agreed.insert(self.founder.clone(), founder_standing);
            standing = agreed;
            book = self.select_book(&standing);
            newest = self.newest_grants(&standing);
            contested = true;
        }
        if newest.len() > MAX_SUBJECTS && self.generation > 0 {
            self.bound_hits += 1;
            return self.view.clone();
        }
        let mut officers = BTreeSet::new();
        for (subject, g) in &newest {
            if g.names(Role::Officer.wire())
                && g.live_at(now)
                && book.as_ref().is_some_and(|b| b.lists(subject))
                && standing.get(&g.issuer).is_some_and(|s| {
                    matches!(s.standing, Standing::Founder | Standing::Officer)
                        && s.depth < MAX_CHAIN
                })
            {
                officers.insert(subject.clone());
            }
        }
        let lapsed_newer = self.lapsed_newer(&newest, &standing);
        let mut live_delegations = BTreeMap::new();
        for peer in self.delegations.keys() {
            let live = self.live_delegations(peer, now, book.as_ref());
            if !live.is_empty() {
                live_delegations.insert(peer.clone(), live);
            }
        }
        let (valid_from, valid_until) = self.bounds(now);
        self.generation += 1;
        View {
            book,
            standing,
            newest,
            lapsed_newer,
            officers,
            live_delegations,
            valid_from,
            valid_until,
            contested,
        }
    }

    /// The newest book whose signer has standing, walking every such book oldest first (a
    /// steward's book is judged against the one counted before it).
    fn select_book(&self, standing: &BTreeMap<String, SignerStanding>) -> Option<RoleBook> {
        let mut candidates: Vec<&RoleBook> = self
            .books
            .iter()
            .filter(|(signer, _)| standing.contains_key(*signer))
            .flat_map(|(_, books)| books.iter())
            .collect();
        candidates.sort_by(|a, b| RoleBook::newest_order(a, b));
        let mut counted: Option<&RoleBook> = None;
        for b in candidates {
            let s = standing
                .get(&b.issuer)
                .map_or(Standing::None, |s| s.standing);
            if book_refusal_after(b, s, counted).is_none() {
                counted = Some(b);
            }
        }
        counted.cloned()
    }

    /// Per subject, the grant that counts: each signer's newest allowed grant, folded oldest first,
    /// each replacing the counted one only when it outranks it (D46, [`replace_refusal`]).
    fn newest_grants(
        &self,
        standing: &BTreeMap<String, SignerStanding>,
    ) -> BTreeMap<String, RoleGrant> {
        let mut out = BTreeMap::new();
        for (subject, by_signer) in &self.grants {
            let mut candidates: Vec<&RoleGrant> = Vec::new();
            for (signer, list) in by_signer {
                let Some(s) = standing.get(signer) else {
                    continue;
                };
                if let Some(g) = list
                    .iter()
                    .rev()
                    .find(|g| grant_refusal(g, s.standing).is_none())
                {
                    candidates.push(g);
                }
            }
            candidates.sort_by(|a, b| RoleGrant::newest_order(a, b));
            let mut counted: Option<&RoleGrant> = None;
            for g in candidates {
                let replaces = match counted {
                    None => true,
                    Some(c) => replace_refusal(
                        standing[&c.issuer].standing,
                        &c.roles,
                        standing[&g.issuer].standing,
                        &g.roles,
                    )
                    .is_none(),
                };
                if replaces {
                    counted = Some(g);
                }
            }
            if let Some(counted) = counted {
                out.insert(subject.clone(), counted.clone());
            }
        }
        out
    }

    /// Standing from the counted book and grants: a tree rooted at the founder, at most
    /// [`MAX_CHAIN`] grants deep. Only peers sign (D21).
    fn derive_standing(
        &self,
        book: Option<&RoleBook>,
        newest: &BTreeMap<String, RoleGrant>,
        now: i64,
    ) -> BTreeMap<String, SignerStanding> {
        let mut out = BTreeMap::new();
        out.insert(
            self.founder.clone(),
            SignerStanding {
                standing: Standing::Founder,
                depth: 0,
            },
        );
        for depth in 1..=MAX_CHAIN {
            let mut grew = Vec::new();
            for (subject, g) in newest {
                if !is_peer_subject(subject) {
                    continue;
                }
                let peer = &subject[PEER_PREFIX.len()..];
                if out.contains_key(peer) || self.revoked.contains(peer) || !g.live_at(now) {
                    continue;
                }
                let Some(signer) = out.get(&g.issuer).copied() else {
                    continue;
                };
                if signer.depth != depth - 1 {
                    continue;
                }
                let signer_is_officer =
                    matches!(signer.standing, Standing::Founder | Standing::Officer);
                if g.names(Role::Officer.wire())
                    && signer_is_officer
                    && book.is_some_and(|b| b.lists(subject))
                {
                    grew.push((peer.to_owned(), Standing::Officer));
                } else if g.names(Role::Steward.wire()) {
                    grew.push((peer.to_owned(), Standing::Steward));
                }
            }
            if grew.is_empty() {
                break;
            }
            for (peer, standing) in grew {
                out.entry(peer)
                    .or_insert(SignerStanding { standing, depth });
            }
        }
        out
    }

    /// Per subject, the newest grant from a signer without standing that is newer than the
    /// counted one, for the explanation.
    fn lapsed_newer(
        &self,
        newest: &BTreeMap<String, RoleGrant>,
        standing: &BTreeMap<String, SignerStanding>,
    ) -> BTreeMap<String, RoleGrant> {
        let mut out: BTreeMap<String, RoleGrant> = BTreeMap::new();
        for (subject, by_signer) in &self.grants {
            let counted = newest.get(subject);
            for (signer, list) in by_signer {
                if standing.contains_key(signer) {
                    continue;
                }
                let Some(g) = list.last() else {
                    continue;
                };
                if counted.is_none_or(|c| RoleGrant::newest_order(g, c).is_gt())
                    && out
                        .get(subject)
                        .is_none_or(|held| RoleGrant::newest_order(g, held).is_gt())
                {
                    out.insert(subject.clone(), g.clone());
                }
            }
        }
        out
    }

    /// The instants between which the view's liveness does not move.
    fn bounds(&self, now: i64) -> (i64, i64) {
        let (mut from, mut until) = (i64::MIN, i64::MAX);
        let mut edge = |edge: i64| {
            if edge > now {
                until = until.min(edge);
            } else {
                from = from.max(edge);
            }
        };
        for by_signer in self.grants.values() {
            for list in by_signer.values() {
                for g in list {
                    edge(ceil_millis(g.not_before.plus_millis(-MAX_DRIFT_MILLIS)));
                    edge(ceil_millis(g.not_after));
                }
            }
        }
        for proved in self.delegations.values() {
            for p in proved.values() {
                edge(p.not_after_ms);
            }
        }
        (from, until)
    }

    // ------------------------------------------------------------------------------- reading

    /// The newest valid book from a signer with standing, or `None` before any.
    pub fn book(&mut self, now_ms: i64) -> Option<&RoleBook> {
        self.refresh(now_ms);
        self.view.book.as_ref()
    }

    /// The version of the counted book, 0 before any.
    pub fn book_version(&mut self, now_ms: i64) -> i64 {
        self.book(now_ms).map_or(0, |b| b.version)
    }

    /// The standing of a signer now.
    pub fn standing(&mut self, signer: &str, now_ms: i64) -> Standing {
        self.refresh(now_ms);
        self.standing_in_view(signer)
    }

    fn standing_in_view(&self, signer: &str) -> Standing {
        self.view
            .standing
            .get(signer)
            .map_or(Standing::None, |s| s.standing)
    }

    /// Every signer with standing, and its role and depth.
    pub fn signers(&mut self, now_ms: i64) -> BTreeMap<String, SignerStanding> {
        self.refresh(now_ms);
        self.view.standing.clone()
    }

    /// The newest counted grant for a subject, live or not.
    pub fn grant(&mut self, subject: &str, now_ms: i64) -> Option<RoleGrant> {
        self.refresh(now_ms);
        self.view.newest.get(subject).cloned()
    }

    /// The roles a person holds now (SPEC §7.5a draft *Person subjects*, 2026-12-20; Java
    /// `WarrantsIndex.personRoles`): of the counted grant of its `person:`
    /// subject, when it is live, each role the counted book defines as a custom role that carries
    /// no permission ([`person_role`](super::person_role)). A lookup only: no agent, peer or
    /// delegation is ever judged under a person subject ([`Self::subjects_of`]), so a person grant
    /// admits no write, take or read, gives no standing and never rides the `aspace:roles` hint.
    /// Empty with no live grant or no counted book; an error for a subject that is not `person:`.
    pub fn person_roles(&mut self, subject: &str, now_ms: i64) -> Result<BTreeSet<String>, String> {
        if !is_person_subject(subject) {
            return Err(format!("not a person: subject: {subject}"));
        }
        self.refresh(now_ms);
        let (Some(grant), Some(book)) = (self.view.newest.get(subject), self.view.book.as_ref())
        else {
            return Ok(BTreeSet::new());
        };
        if grant.revokes() || !grant.live_at(now_ms) {
            return Ok(BTreeSet::new());
        }
        Ok(grant
            .roles
            .iter()
            .filter(|role| person_role(role, Some(book)))
            .cloned()
            .collect())
    }

    /// The latest `notAfter` of every grant this index holds for a subject, from any signer,
    /// counted or not (Java `WarrantsIndex.heldUntil`): how long a revocation of the subject must
    /// be kept (SPEC §7.5a draft *Revocations*), so a replica that joins later never
    /// finds the revoked grant without its revocation. `None` when it holds no grant for it.
    pub fn held_until(&self, subject: &str) -> Option<Instant> {
        self.grants
            .get(subject)?
            .values()
            .flatten()
            .map(|grant| grant.not_after)
            .max()
    }

    /// Every subject's newest counted grant.
    pub fn grants(&mut self, now_ms: i64) -> BTreeMap<String, RoleGrant> {
        self.refresh(now_ms);
        self.view.newest.clone()
    }

    /// Whether the last compile failed closed on two signers revoking each other.
    pub fn contested(&mut self, now_ms: i64) -> bool {
        self.refresh(now_ms);
        self.view.contested
    }

    /// The officers: the founder first, then every listed subject with a live officer grant
    /// from the founder or an officer.
    pub fn officers(&mut self, now_ms: i64) -> Vec<String> {
        self.refresh(now_ms);
        let mut out = vec![peer_subject(&self.founder)];
        out.extend(self.view.officers.iter().cloned());
        out
    }

    /// The subjects an agent (`<peer>/<local name>`) is judged under now: its peer, itself
    /// (unless it asks as the bare peer, [`PEER_ASKS`]), and each live delegation its peer
    /// proved.
    pub fn subjects_of(&mut self, agent: &str, now_ms: i64) -> Vec<String> {
        self.refresh(now_ms);
        self.subjects_in_view(agent, now_ms)
    }

    fn subjects_in_view(&self, agent: &str, now_ms: i64) -> Vec<String> {
        let peer = peer_of(agent);
        let mut out = vec![peer_subject(peer)];
        if !asks_as_peer(agent) {
            out.push(agent_subject(agent));
        }
        out.extend(self.live_delegations(peer, now_ms, self.view.book.as_ref()));
        out
    }

    /// Whether the agent holds `officer` now.
    pub fn is_officer(&mut self, agent: &str, now_ms: i64) -> bool {
        self.refresh(now_ms);
        self.officer_in_view(agent)
    }

    fn officer_in_view(&self, agent: &str) -> bool {
        let peer = peer_of(agent);
        if peer == self.founder {
            return true;
        }
        self.view.officers.contains(&peer_subject(peer))
            || (!asks_as_peer(agent) && self.view.officers.contains(&agent_subject(agent)))
    }

    /// The roles an agent holds now: the union of the live counted grants of its subjects, with
    /// `member` unless `observer` is its only role, and `officer` for an officer.
    pub fn roles(&mut self, agent: &str, now_ms: i64) -> BTreeSet<String> {
        self.refresh(now_ms);
        let granted = self.granted(agent, now_ms);
        let mut out = granted.clone();
        if self.officer_in_view(agent) {
            out.insert(Role::Officer.wire().to_owned());
        } else {
            out.remove(Role::Officer.wire());
        }
        if !observer_only(&granted) {
            out.insert(Role::Member.wire().to_owned());
        }
        out
    }

    fn granted(&self, agent: &str, now_ms: i64) -> BTreeSet<String> {
        self.granted_for(agent, now_ms, None)
    }

    /// The roles an agent holds for an act (D65, Java `WarrantsIndex.granted(agent, view, now,
    /// actMillis)`): of each of its subjects' counted grants, one live on the judge's clock, or
    /// one that names roles and was live at the act's own time `act_ms` (at most the judge's
    /// clock; `None` for an act judged as it happens). A revocation counts for no act.
    fn granted_for(&self, agent: &str, now_ms: i64, act_ms: Option<i64>) -> BTreeSet<String> {
        let mut roles = BTreeSet::new();
        for subject in self.subjects_in_view(agent, now_ms) {
            if let Some(g) = self.view.newest.get(&subject)
                && counts_for(g, now_ms, act_ms)
            {
                roles.extend(g.roles.iter().cloned());
            }
        }
        roles
    }

    // ------------------------------------------------------------------- read secrecy (D29)

    /// Whether a peer reads a space now, as a holder judges whom it serves (SPEC §7.5a *Read
    /// secrecy*, D29a; Java `WarrantsIndex.peerReads`): the founder and every officer peer do (an
    /// officer listed by its peer subject or by any of its agents); in a space that is not
    /// `closed` every peer does; in a `closed` space a peer does when its peer subject, a
    /// delegation it proved that proves now, or the subject of any of its agents holds a live
    /// counted grant of a role with `read` on the space for every kind (`read <space>` or
    /// `read *`), or with `take` on it of any kind, own or any (D29g: take implies serving). A
    /// `read` limited to one kind serves no stream, since a stream carries every kind.
    /// `warrants` is read by every peer. Before any book counts every space is `closed` (D27), so
    /// only the founder reads.
    pub fn peer_reads(&mut self, peer: &str, space: &str, now_ms: i64) -> bool {
        self.peer_may(peer, READ, space, now_ms)
    }

    /// Whether a peer may write into a space now by its roles (D29b; Java
    /// `WarrantsIndex.peerWrites`), as [`WarrantsIndex::peer_reads`] judges, with `write` of any
    /// kind, own or any. A `closed` space's writer without `read` is a drop box.
    pub fn peer_writes(&mut self, peer: &str, space: &str, now_ms: i64) -> bool {
        self.peer_may(peer, WRITE, space, now_ms)
    }

    fn peer_may(&mut self, peer: &str, verb: &str, space: &str, now_ms: i64) -> bool {
        self.refresh(now_ms);
        if self.peer_answers.0 != self.compiles {
            self.peer_answers = (self.compiles, HashMap::new());
        }
        let key = format!("{verb}\0{space}\0{peer}");
        if let Some(known) = self.peer_answers.1.get(&key) {
            return *known;
        }
        let may = self.compute_peer_may(peer, verb, space, now_ms);
        if self.peer_answers.1.len() < PEER_ANSWERS_MAX {
            self.peer_answers.1.insert(key, may);
        }
        may
    }

    fn compute_peer_may(&self, peer: &str, verb: &str, space: &str, now_ms: i64) -> bool {
        if space == SPACE {
            return verb == READ || peer == self.founder; // every member reads warrants
        }
        if peer == self.founder {
            return true;
        }
        if self
            .view
            .officers
            .iter()
            .any(|officer| names_signer(officer, peer))
        {
            return true;
        }
        if posture_of(self.view.book.as_ref(), space) != Posture::Closed {
            return true;
        }
        let mut subjects: Vec<String> = self
            .view
            .newest
            .keys()
            .filter(|subject| names_signer(subject, peer))
            .cloned()
            .collect();
        subjects.extend(self.live_delegations(peer, now_ms, self.view.book.as_ref()));
        subjects.iter().any(|subject| {
            self.view
                .newest
                .get(subject)
                .filter(|grant| grant.live_at(now_ms))
                .is_some_and(|grant| {
                    grant.roles.iter().any(|role| {
                        self.role_permissions(role).iter().any(|p| {
                            !p.is_operation() && covers_space(p, space) && grants_serving(verb, p)
                        })
                    })
                })
        })
    }

    fn role_permissions(&self, role: &str) -> &[Permission] {
        self.view
            .book
            .as_ref()
            .and_then(|book| book.role(role))
            .map(|r| r.grants.as_slice())
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------------------- judging

    /// Judges one act of one agent on one entry (Java `WarrantsIndex.judge`): an officer may do
    /// anything; a reserved kind needs a permission naming it; an attested tag needs `stamp` for
    /// it; otherwise the space's posture gives a member what SPEC §7.5a says and the agent's
    /// roles add their permissions. `kind` is the entry's schema name (`None` when unknown),
    /// `own` whether the entry is the agent's own, `tags` the write's tags.
    #[allow(clippy::too_many_arguments)]
    pub fn judge(
        &mut self,
        agent: &str,
        verb: &str,
        space: &str,
        kind: Option<&str>,
        own: bool,
        tags: &Map,
        now_ms: i64,
    ) -> Decision {
        self.judge_act(agent, verb, space, kind, own, tags, now_ms, None)
    }

    /// As [`WarrantsIndex::judge`], for an act stamped at `act_ms` (D65, SPEC §7.5a draft; Java
    /// `WarrantsIndex.judge(..., nowMillis, actMillis)`): a merged entry's write, renewal or
    /// completion, or a merged take claim. A grant that names roles and was live at the act's
    /// time counts for it even after it ended, so what a party did while it held the role still
    /// merges at a replica that hears it after the party retired; a revocation, a grant that
    /// names no role, counts for no act ([`counts_for`]). `None` judges the act as it happens.
    #[allow(clippy::too_many_arguments)]
    pub fn judge_act(
        &mut self,
        agent: &str,
        verb: &str,
        space: &str,
        kind: Option<&str>,
        own: bool,
        tags: &Map,
        now_ms: i64,
        act_ms: Option<i64>,
    ) -> Decision {
        self.refresh(now_ms);
        let whose = if own { OWN } else { ANY };
        if self.officer_in_view(agent) {
            return Decision {
                permitted: true,
                reason: None,
                explain: "officer: every right".to_owned(),
                officer: true,
            };
        }
        let granted = self.granted_for(agent, now_ms, act_ms);
        let member = !observer_only(&granted);
        let book = self.view.book.as_ref();
        let posture = posture_of(book, space);
        let reserved = reserved(kind);
        let attested = book.map(|b| b.attested_of(space)).unwrap_or_default();
        let mut claimed: Vec<String> = Vec::new();
        if verb == WRITE && !attested.is_empty() {
            for key in tags.keys().filter_map(|k| k.as_str()) {
                if attested.iter().any(|a| a == key) {
                    claimed.push(key.to_owned());
                }
            }
            claimed.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        }
        let by_posture = !reserved
            && if member {
                posture.member_may(verb, whose)
            } else {
                verb == READ && posture != Posture::Closed
            };
        let mut covering: Option<&Permission> = None;
        let mut space_named = false;
        let mut own_only = false;
        'search: for role in &granted {
            for p in self.role_permissions(role) {
                if p.is_operation() || p.verb() != verb || !covers_space(p, space) {
                    continue;
                }
                space_named = true;
                if !covers_kind(p, kind) {
                    continue;
                }
                if p.whose() != Some(ANY) && !own {
                    own_only = true;
                    continue;
                }
                covering = Some(p);
                break 'search;
            }
        }
        let acts = by_posture || covering.is_some();
        let stamps = claimed.is_empty() || self.stamps_all(&granted, space, kind, &claimed);
        if acts && stamps {
            let explain = match covering {
                Some(p) => format!(
                    "allowed by {} (roles {})",
                    p.text(),
                    granted.iter().cloned().collect::<Vec<_>>().join(",")
                ),
                None => format!(
                    "allowed by posture {}{}",
                    posture.wire(),
                    if member { "" } else { " (observer)" }
                ),
            };
            return Decision {
                permitted: true,
                reason: None,
                explain,
                officer: false,
            };
        }
        let needed = needed_text(
            verb,
            space,
            kind,
            if verb == WRITE { OWN } else { whose },
            &claimed,
        );
        let holders = self.holders(verb, space, kind, own, &claimed);
        let reason = if acts {
            "stamp".to_owned()
        } else {
            self.refusal_reason(agent, now_ms, reserved, space_named, own_only, &granted)
        };
        let explain = format!(
            "{needed} needs {holders}; posture {}{}; roles {}; book {}{}",
            posture.wire(),
            if member { "" } else { ", observer only" },
            if granted.is_empty() {
                "none".to_owned()
            } else {
                granted.iter().cloned().collect::<Vec<_>>().join(",")
            },
            book.map_or("none".to_owned(), |b| format!("v{}", b.version)),
            self.reason_detail(&reason, agent, now_ms)
        );
        Decision {
            permitted: false,
            reason: Some(reason),
            explain,
            officer: false,
        }
    }

    fn stamps_all(
        &self,
        granted: &BTreeSet<String>,
        space: &str,
        kind: Option<&str>,
        claimed: &[String],
    ) -> bool {
        let mut covered = BTreeSet::new();
        for role in granted {
            for p in self.role_permissions(role) {
                if p.verb() == WRITE
                    && covers_space(p, space)
                    && covers_kind(p, kind)
                    && let Some(stamp) = p.stamp()
                {
                    covered.extend(stamp.iter().cloned());
                }
            }
        }
        claimed.iter().all(|tag| covered.contains(tag))
    }

    fn refusal_reason(
        &self,
        agent: &str,
        now: i64,
        reserved: bool,
        space_named: bool,
        own_only: bool,
        granted: &BTreeSet<String>,
    ) -> String {
        let subjects = self.subjects_in_view(agent, now);
        let peer = peer_of(agent);
        if subjects
            .iter()
            .any(|s| self.view.lapsed_newer.contains_key(s))
        {
            return "standing".to_owned();
        }
        let now_instant = Instant::from_millis(now);
        if subjects.iter().any(|s| {
            self.view
                .newest
                .get(s)
                .is_some_and(|g| !g.revokes() && now_instant >= g.not_after)
        }) {
            return "expired".to_owned();
        }
        let live_grant = |s: &String| self.view.newest.get(s).is_some_and(|g| !g.revokes());
        if self.expired_delegations(peer, now).iter().any(live_grant) {
            return "expired".to_owned();
        }
        if self
            .untrusted_delegations(peer, now, self.view.book.as_ref())
            .iter()
            .any(live_grant)
        {
            return "standing".to_owned();
        }
        let Some(book) = &self.view.book else {
            return "no-book".to_owned();
        };
        if subjects.iter().any(|s| {
            self.view
                .newest
                .get(s)
                .is_some_and(|g| g.book > book.version)
        }) {
            return "late-book".to_owned();
        }
        if own_only {
            return "others".to_owned();
        }
        if space_named || reserved {
            return "kind".to_owned();
        }
        if granted.is_empty() {
            return "no-grant".to_owned();
        }
        "posture".to_owned()
    }

    fn reason_detail(&self, reason: &str, agent: &str, now: i64) -> String {
        let peer = peer_of(agent);
        match reason {
            "standing" => {
                for subject in self.subjects_in_view(agent, now) {
                    if let Some(lapsed) = self.view.lapsed_newer.get(&subject) {
                        return format!(
                            "; the newest grant for {subject} (v{}) is from {}, which has no standing",
                            lapsed.version,
                            display_peer(&lapsed.issuer)
                        );
                    }
                }
                let untrusted = self.untrusted_delegations(peer, now, self.view.book.as_ref());
                if untrusted.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; the delegation that proves {} was signed by a key the book does not trust (delegationKeys)",
                        untrusted.into_iter().collect::<Vec<_>>().join(",")
                    )
                }
            }
            "expired" => {
                if self
                    .expired_delegations(peer, now)
                    .iter()
                    .any(|d| self.view.newest.contains_key(d))
                {
                    "; the delegation that proves the granted subject has expired".to_owned()
                } else {
                    "; the newest grant has passed notAfter".to_owned()
                }
            }
            "late-book" => "; a grant names a newer book than this replica holds".to_owned(),
            "no-book" => "; this replica holds no counted role book yet, so every space is closed until it arrives (D27)".to_owned(),
            _ => String::new(),
        }
    }

    /// Who holds a permission covering the act: the book's custom roles that do, and officer.
    fn holders(
        &self,
        verb: &str,
        space: &str,
        kind: Option<&str>,
        own: bool,
        claimed: &[String],
    ) -> String {
        let mut names = BTreeSet::new();
        if let Some(book) = &self.view.book {
            for (name, role) in &book.roles {
                for p in &role.grants {
                    if !p.is_operation()
                        && p.verb() == verb
                        && covers_space(p, space)
                        && covers_kind(p, kind)
                        && (own || p.whose() == Some(ANY))
                        && (claimed.is_empty()
                            || p.stamp().is_some_and(|stamp| {
                                claimed.iter().all(|c| stamp.iter().any(|s| s == c))
                            }))
                    {
                        names.insert(name.clone());
                    }
                }
            }
        }
        names.insert(Role::Officer.wire().to_owned());
        format!(
            "role {}",
            names.into_iter().collect::<Vec<_>>().join(" or ")
        )
    }

    /// Judges an `op` question (Java `judgeOperation`): `None` when the book names no `op`
    /// permission for the operation (the group's other authorizer answers), else whether the
    /// agent holds one for the scope.
    pub fn judge_operation(
        &mut self,
        agent: &str,
        operation: &str,
        scope: &str,
        now_ms: i64,
    ) -> Option<bool> {
        self.refresh(now_ms);
        let named = self.view.book.as_ref().is_some_and(|book| {
            book.roles.iter().any(|(_, role)| {
                role.grants
                    .iter()
                    .any(|p| p.is_operation() && p.op() == Some(operation))
            })
        });
        if !named {
            return None;
        }
        if self.officer_in_view(agent) {
            return Some(true);
        }
        for role in self.granted(agent, now_ms) {
            for p in self.role_permissions(&role) {
                if p.is_operation()
                    && p.op() == Some(operation)
                    && p.scope().is_none_or(|s| s == scope)
                {
                    return Some(true);
                }
            }
        }
        Some(false)
    }

    /// The space questions of an `Authorizer` (Java `WarrantsAuthorizer`): `SPACE_READ`,
    /// `SPACE_WRITE` and `SPACE_TAKE` on a space are answered from the warrants (an officer
    /// holds everything; a read needs `read`; a write or take holds when the agent may act on its
    /// own entries or any); `KEY_HOLDER` of a space the book names is `read` on it; an
    /// operation the book names in an `op` permission is answered from the roles. `None` when
    /// the warrants do not decide (an empty scope, or an operation the book does not name): the
    /// group's other authorizer answers.
    pub fn authorizes(
        &mut self,
        agent: &str,
        operation: &str,
        scope: &str,
        now_ms: i64,
    ) -> Option<bool> {
        if self.is_officer(agent, now_ms) {
            return Some(true);
        }
        let none = Map::new();
        match operation {
            "SPACE_WRITE" | "SPACE_TAKE" | "SPACE_READ" => {
                if scope.is_empty() {
                    return None;
                }
                let verb = match operation {
                    "SPACE_WRITE" => WRITE,
                    "SPACE_TAKE" => super::TAKE,
                    _ => READ,
                };
                let any = self
                    .judge(agent, verb, scope, None, false, &none, now_ms)
                    .permitted;
                return Some(
                    any || (verb != READ
                        && self
                            .judge(agent, verb, scope, None, true, &none, now_ms)
                            .permitted),
                );
            }
            "KEY_HOLDER"
                if !scope.is_empty()
                    && self.book(now_ms).is_some_and(|b| b.rule(scope).is_some()) =>
            {
                return Some(
                    self.judge(agent, READ, scope, None, false, &none, now_ms)
                        .permitted,
                );
            }
            _ => {}
        }
        self.judge_operation(agent, operation, scope, now_ms)
    }

    /// Judges a book or grant written into `warrants` by `writer` (an agent id): it must verify,
    /// name this group, be signed by the writer's own peer, and come from a signer whose standing
    /// allows it. A forgery strikes; a signer without standing (yet) is late evidence and does
    /// not. `record` is the decoded value, `None` when the entry did not decode.
    pub fn judge_record(
        &mut self,
        record: Option<&WarrantsRecord>,
        writer: &str,
        now_ms: i64,
    ) -> RecordVerdict {
        self.refresh(now_ms);
        let writer_peer = peer_of(writer);
        match record {
            Some(WarrantsRecord::Book(b)) => {
                if b.group != self.group || !b.verifies() || b.issuer != writer_peer {
                    return forged(
                        "a role book that does not verify, names another group or was written by a peer other than its signer",
                    );
                }
                let s = self.standing_in_view(&b.issuer);
                match book_refusal_after(b, s, self.view.book.as_ref()) {
                    Some(r) => refused(r),
                    None => RecordVerdict {
                        counts: true,
                        reason: None,
                        strikes: false,
                        explain: format!(
                            "book v{} from a {}",
                            b.version,
                            s.as_str().to_uppercase()
                        ),
                    },
                }
            }
            Some(WarrantsRecord::Grant(g)) => {
                if g.group != self.group || !g.verifies() || g.issuer != writer_peer {
                    return forged(
                        "a role grant that does not verify, names another group or was written by a peer other than its signer",
                    );
                }
                let s = self.standing_in_view(&g.issuer);
                // D46: a newer grant that does not outrank the counted one never counts; it
                // verifies, so no strike
                let outranked = self.view.newest.get(&g.subject).and_then(|c| {
                    if RoleGrant::newest_order(g, c).is_gt() {
                        replace_refusal(self.standing_in_view(&c.issuer), &c.roles, s, &g.roles)
                    } else {
                        None
                    }
                });
                match grant_refusal(g, s).or(outranked) {
                    Some(r) => refused(r),
                    None => RecordVerdict {
                        counts: true,
                        reason: None,
                        strikes: false,
                        explain: format!(
                            "grant v{} for {} from a {}",
                            g.version,
                            g.subject,
                            s.as_str().to_uppercase()
                        ),
                    },
                }
            }
            None => forged("an entry of a reserved warrants kind that does not decode"),
        }
    }
}

/// A decoded entry of a reserved warrants kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarrantsRecord {
    /// A role book.
    Book(RoleBook),
    /// A role grant.
    Grant(RoleGrant),
}

impl WarrantsRecord {
    /// The record an entry of schema `kind` carries in `payload`, read strictly; `None` when the
    /// kind is not a warrants record or the payload does not decode.
    pub fn read(kind: &str, payload: &[u8]) -> Option<WarrantsRecord> {
        match kind {
            BOOK_TYPE => RoleBook::read(payload).ok().map(WarrantsRecord::Book),
            GRANT_TYPE => RoleGrant::read(payload).ok().map(WarrantsRecord::Grant),
            _ => None,
        }
    }
}

fn forged(explain: &str) -> RecordVerdict {
    RecordVerdict {
        counts: false,
        reason: Some("forged".to_owned()),
        strikes: true,
        explain: explain.to_owned(),
    }
}

fn refused(refusal: String) -> RecordVerdict {
    let reason = refusal
        .split_once(':')
        .map_or(refusal.as_str(), |(word, _)| word)
        .to_owned();
    RecordVerdict {
        counts: false,
        reason: Some(reason),
        strikes: false,
        explain: refusal,
    }
}

/// The epoch millisecond from which an instant has passed: its milliseconds, one more when a
/// fraction of a millisecond remains.
fn ceil_millis(instant: Instant) -> i64 {
    let floor = instant.millis();
    if Instant::from_millis(floor) < instant {
        floor.saturating_add(1)
    } else {
        floor
    }
}

fn asks_as_peer(agent: &str) -> bool {
    agent
        .split_once('/')
        .is_none_or(|(_, local)| local == PEER_ASKS)
}

fn observer_only(granted: &BTreeSet<String>) -> bool {
    let rest: Vec<&String> = granted
        .iter()
        .filter(|r| r.as_str() != Role::Member.wire())
        .collect();
    rest.len() == 1 && rest[0] == Role::Observer.wire()
}

fn display_peer(peer: &str) -> String {
    let units: Vec<u16> = peer.encode_utf16().collect();
    if units.len() <= 10 {
        format!("peer:{peer}")
    } else {
        format!("peer:{}…", String::from_utf16_lossy(&units[..10]))
    }
}

/// A space's posture under the counted book: before any book counts, every space is `closed`
/// (D27, closed until the book arrives).
pub fn posture_of(book: Option<&RoleBook>, space: &str) -> Posture {
    book.map_or(Posture::Closed, |b| b.posture_of(space))
}

/// Whether a permission's space covers a space: the same name, or `*` for every space but
/// `warrants`.
pub fn covers_space(p: &Permission, space: &str) -> bool {
    match p.space() {
        Some(EVERY_SPACE) => space != SPACE,
        Some(named) => named == space,
        None => false,
    }
}

/// Whether a permission counts toward a peer's `verb` on a closed space for serving (D29a, D29g;
/// Java `grantsServing`): for `read`, a `read` without a kind, or a `take` of any kind, own or any
/// (a peer that may take is served as a reader, since it cannot take what its replica cannot
/// see); for `write`, a `write` of any kind.
fn grants_serving(verb: &str, p: &Permission) -> bool {
    if verb == READ {
        return (p.verb() == READ && p.kind().is_none()) || p.verb() == TAKE;
    }
    p.verb() == verb
}

/// Whether a permission's kind covers an entry's schema name: no kind covers every kind but the
/// reserved ones; a kind covers the same schema name, or one whose tail after a `.`, `$` or `/`
/// boundary it names (D36, [`super::kind_covers`]).
pub fn covers_kind(p: &Permission, kind: Option<&str>) -> bool {
    match p.kind() {
        None => !reserved(kind),
        Some(named) => super::kind_covers(named, kind),
    }
}

/// Whether a schema name is one of the reserved kinds: the two warrants records and the space
/// credential.
pub fn reserved(kind: Option<&str>) -> bool {
    matches!(kind, Some(BOOK_TYPE | GRANT_TYPE | CREDENTIAL_TYPE))
}

/// The kind as a refusal names it (D36): the schema name's last tail, else the full name, else
/// none ([`super::naming_kind`]).
fn short_kind(kind: Option<&str>) -> Option<&str> {
    super::naming_kind(kind)
}

/// The text of the permission an act needs (Java builds it with `Permission.of(...).text()`).
fn needed_text(
    verb: &str,
    space: &str,
    kind: Option<&str>,
    whose: &str,
    claimed: &[String],
) -> String {
    let mut out = format!("{verb} {space}");
    if let Some(kind) = short_kind(kind) {
        out.push('/');
        out.push_str(kind);
    }
    out.push(' ');
    out.push_str(whose);
    if !claimed.is_empty() {
        let mut tags = claimed.to_vec();
        tags.sort_by(|a, b| super::key_order(a, b));
        out.push_str(" stamp ");
        out.push_str(&tags.join(","));
    }
    out
}
