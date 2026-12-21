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

//! The warrants of a warranted group (SPEC §7.5a, v0.1.39 draft): roles, postures and
//! permissions judged by every replica, a port of Java's `ai.badmonkey.agentspaces.api.warrants`
//! (`Role`, `Posture`, `Permission`, `RoleBook`, `RoleGrant`, `WarrantRules`) and of the space
//! module's `WarrantsIndex`, with Java as the authority on every byte and verdict. The golden
//! vectors of annex I.10 (`warrants_*` in `tests/golden.json`) pin both.
//!
//! - [`Permission`]: the grammar `<verb> <space>[/<kind>] [own|any] [stamp <tags>]` and
//!   `op <OPERATION> [<scope>]`, refused with the position and the expected token, and the CBOR
//!   form a role book carries (`cond` reserved).
//! - [`RoleBook`] and [`RoleGrant`]: the two reserved records, read strictly, signed by their
//!   issuer peer over `aspace-warrants-v1` and the canonical CBOR without `sig`.
//! - [`grant_refusal`], [`book_refusal_after`]: the signer rules by [`Standing`] (a steward never
//!   grants `officer` or itself, signs no book with a [`sensitive`] permission, and keeps the
//!   officers and the delegation keys of the book it supersedes).
//! - [`hint`], [`read_hint`]: the `aspace:roles` value (1 to 4 signed grants, 2 KiB, never a
//!   `person:` grant).
//! - [`person_subject`], [`is_person_subject`], [`person_role`]: the `person:<sha-256 hex>`
//!   subject (SPEC §7.5a draft *Person subjects*, 2026-12-20), looked up only through
//!   [`WarrantsIndex::person_roles`]; it names custom roles without permissions, and no agent,
//!   peer or delegation is ever judged under it.
//! - [`proven_delegation`]: the `delegation:<hash>` subject a delegated credential proves for
//!   its holder (AZ-J-09), with the delegation's expiry and its signer (D25).
//! - [`WarrantsIndex`]: one replica's view of a group's books and grants, standing rooted at the
//!   founder, and the judgement of each act ([`WarrantsIndex::judge`]) and of each book or grant
//!   written into `warrants` ([`WarrantsIndex::judge_record`]). Before a book counts every space
//!   is `closed` (D27).
//! - Read secrecy (D29): [`WarrantsIndex::peer_reads`] and [`WarrantsIndex::peer_writes`], the
//!   [`Serving`] of a pair ([`serving`], [`gate_serving`]), the drop box ([`drop_box`]), the
//!   attach refusal ([`refuses_attach`]) and the per-agent reads ([`reads_all`], [`reads_any`],
//!   [`admits_read`], [`explain_read`]).
//!
//! Four behaviours, the same in Java and every client:
//!
//! 1. Only a forgery strikes. A book or grant in `warrants` that does not verify, names another group, or
//!    was written by a peer other than its signer can never count: it is dropped and counted `forged` (Java
//!    also strikes the writer; this client keeps no strikes). A record that verifies but whose signer has no
//!    standing yet, or that breaks a signer rule, is dropped and counted without a strike, because the grant
//!    giving the signer standing may still be on its way.
//! 2. A signer writes its own records. A `warrants` entry counts only when the record's `issuer` is the
//!    writing agent's peer; any other writer's copy is a forgery. Grants that travel by other hands ride the
//!    `aspace:roles` hint.
//! 3. Refusals are acknowledged until the warrants move. An entry refused on evidence that may be late is
//!    acknowledged in the digest, so partners stop re-offering it every round, and judged again when the
//!    index moves. A newer book is never fetched by entry id; it arrives by anti-entropy like any entry.
//! 4. A delegation is proved through `aspace:join`. A `delegation:<hash>` subject is proved by the delegated
//!    credential the peer presents to join (or a configured credential hint), never inside `aspace:roles`,
//!    which stays the vector-pinned array of grants; the expiry and the book's trusted keys (D25) apply at
//!    each judgement.
//!
//! A take or completion whose entry a replica does not hold yet is not judged (D50): it waits, acknowledged
//! like other late evidence, in [`PendingClaims`], and is judged by the entry's real writer once the record
//! arrives, so an owner's take of its own entry heard before the entry lands, and a stranger's is still refused.
//!
//! A legacy group never builds any of this, so its frames, advertisements and records are
//! untouched. The module is sans-IO: every instant is an argument in epoch milliseconds.
#![warn(missing_docs)]

mod index;
mod pending;
mod permission;
mod records;
mod secrecy;

pub use index::{
    Decision, MAX_BOOK_ISSUERS, MAX_BOOKS_PER_ISSUER, MAX_PER_ISSUER, MAX_SUBJECTS, Offer,
    PEER_ANSWERS_MAX, PEER_ASKS, ProvedDelegation, RecordVerdict, Refusals, SignerStanding,
    WarrantsIndex, WarrantsRecord, covers_kind, covers_space, posture_of, reserved,
};
pub use pending::{MAX_PENDING_CLAIM_ENTRIES, MAX_PENDING_CLAIMS_PER_ENTRY, PendingClaims};
pub use permission::{
    ANY, EVERY_SPACE, MAX_KIND, MAX_SCOPE, MAX_SPACE, MAX_STAMP, MAX_TAG, MAX_TEXT, OP, OPERATIONS,
    OWN, Permission, PermissionSyntaxError, READ, STAMP, TAKE, WRITE, key_order, kind_covers,
    naming_kind, valid_kind, valid_space, valid_tag,
};
pub use records::{
    CustomRole, Instant, MAX_ATTESTED, MAX_BOOK_BYTES, MAX_DELEGATION_KEYS, MAX_GRANT_ROLES,
    MAX_OFFICERS, MAX_PERMISSIONS, MAX_ROLES, MAX_SAY, MAX_SPACES, RoleBook, RoleGrant, SpaceRule,
};
pub use secrecy::{
    Serving, WITHHELD_KINDS, admits_read, drop_box, explain_read, gate_serving,
    posture as space_posture, reads_all, reads_any, refuses_attach, serving, space_of_stream,
};

use crate::cbor::{self, Value};
use crate::crypto;
use crate::identity::Identity;
use crate::ids;
use crate::social;

/// The reserved space a warranted group keeps its role books and grants in.
pub const SPACE: &str = "warrants";
/// The self-advertisement hint a peer carries its own grants under.
pub const ROLES_HINT: &str = "aspace:roles";
/// The capability hint every member of a warranted group advertises.
pub const AUTHZ_HINT: &str = "wire.authz";
/// The value of [`AUTHZ_HINT`].
pub const AUTHZ_HINT_VALUE: &str = "1";
/// The label every book and grant signature is made under.
pub const SIGNING_LABEL: &str = "aspace-warrants-v1";
/// The schema name of the reserved role book type.
pub const BOOK_TYPE: &str = "ai.badmonkey.agentspaces.api.warrants.RoleBook#v1";
/// The schema name of the reserved role grant type.
pub const GRANT_TYPE: &str = "ai.badmonkey.agentspaces.api.warrants.RoleGrant#v1";
/// The schema name of the space credential, the third reserved kind.
pub const CREDENTIAL_TYPE: &str = "ai.badmonkey.agentspaces.space.replicated.SpaceCredential#v1";
/// The clock skew a grant's `notBefore` is judged with (ten minutes).
pub const MAX_DRIFT_MILLIS: i64 = 10 * 60 * 1000;
/// The lifetime of a grant when its signer names none (seven days); renewed daily.
pub const DEFAULT_GRANT_LIFETIME_MILLIS: i64 = 7 * 24 * 3600 * 1000;
/// The longest lifetime a grant may have (30 days).
pub const MAX_GRANT_LIFETIME_MILLIS: i64 = 30 * 24 * 3600 * 1000;
/// The write lease of a role book entry (365 days); renewed at two thirds.
pub const BOOK_LEASE_MILLIS: i64 = 365 * 24 * 3600 * 1000;
/// The longest chain of grants from the founder that gives standing.
pub const MAX_CHAIN: usize = 4;
/// The most grants the hint carries.
pub const MAX_HINT_GRANTS: usize = 4;
/// The most bytes the hint's decoded value holds.
pub const MAX_HINT_BYTES: usize = 2048;
/// The prefix of a peer subject.
pub const PEER_PREFIX: &str = "peer:";
/// The prefix of an agent subject.
pub const AGENT_PREFIX: &str = "agent:";
/// The prefix of a delegation subject.
pub const DELEGATION_PREFIX: &str = "delegation:";
/// The prefix of a person subject (SPEC §7.5a draft *Person subjects*, 2026-12-20; Java
/// `WarrantRules.PERSON_PREFIX`): `person:` and the SHA-256, in lower-case hex, of the UTF-8 text
/// `issuer|sub`. Looked up only: a person never acts on the fabric, so no agent is judged under it.
pub const PERSON_PREFIX: &str = "person:";

/// The four built-in roles (Java `Role`). A group cannot redefine them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    /// Every right in every space; signs books and grants of every role.
    Officer,
    /// `member` rights; signs books without a sensitive permission and grants of every role but
    /// `officer`.
    Steward,
    /// What each space's posture gives a member with no grant.
    Member,
    /// Reads `open` and `guarded` spaces and writes nothing that counts.
    Observer,
}

impl Role {
    /// The name a book, a grant and the specification use.
    pub fn wire(self) -> &'static str {
        match self {
            Role::Officer => "officer",
            Role::Steward => "steward",
            Role::Member => "member",
            Role::Observer => "observer",
        }
    }

    /// The built-in role a name denotes, or `None` for a custom role name.
    pub fn parse(name: &str) -> Option<Role> {
        [Role::Officer, Role::Steward, Role::Member, Role::Observer]
            .into_iter()
            .find(|role| role.wire() == name)
    }
}

/// Whether a name has the form of a role name: 1 to 64 characters of `a` to `z`, digits, `.`,
/// `_` and `-`, starting with a letter.
pub fn valid_role_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// What a member with no grant may do in a space (Java `Posture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Posture {
    /// Read; write own; take any. Legacy groups treat every space as open.
    Open,
    /// Read; write own; take own.
    Guarded,
    /// Nothing.
    Closed,
}

impl Posture {
    /// The name a role book carries.
    pub fn wire(self) -> &'static str {
        match self {
            Posture::Open => "open",
            Posture::Guarded => "guarded",
            Posture::Closed => "closed",
        }
    }

    /// The posture a name denotes, or `None`.
    pub fn parse(name: &str) -> Option<Posture> {
        match name {
            "open" => Some(Posture::Open),
            "guarded" => Some(Posture::Guarded),
            "closed" => Some(Posture::Closed),
            _ => None,
        }
    }

    /// Whether a member with no grant may act (Java `Posture.memberMay`): `verb` is `read`,
    /// `write` or `take`, `whose` `own` or `any`.
    pub fn member_may(self, verb: &str, whose: &str) -> bool {
        if self == Posture::Closed {
            return false;
        }
        match verb {
            READ => true,
            WRITE => whose == OWN,
            TAKE => self == Posture::Open || whose == OWN,
            _ => false,
        }
    }
}

/// The standing a judge gives the signer of a book or grant (Java `WarrantRules.Standing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// The founder: always has standing and holds `officer`.
    Founder,
    /// An officer with standing.
    Officer,
    /// A steward with standing.
    Steward,
    /// No standing.
    None,
}

impl Standing {
    /// The name the vectors and the logs use (`founder`, `officer`, `steward`, `none`).
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Founder => "founder",
            Standing::Officer => "officer",
            Standing::Steward => "steward",
            Standing::None => "none",
        }
    }

    /// The standing a name denotes.
    pub fn parse(name: &str) -> Option<Standing> {
        match name {
            "founder" => Some(Standing::Founder),
            "officer" => Some(Standing::Officer),
            "steward" => Some(Standing::Steward),
            "none" => Some(Standing::None),
            _ => None,
        }
    }
}

/// A signer's rank for replacing grants (D46): founder over officer over steward; none lowest.
pub fn rank(standing: Standing) -> u8 {
    match standing {
        Standing::Founder => 3,
        Standing::Officer => 2,
        Standing::Steward => 1,
        Standing::None => 0,
    }
}

/// Whether a signer of this standing may grant the role (D46): the founder and an officer every
/// role, a steward every role but `officer`, a signer without standing none.
pub fn may_grant(signer: Standing, role: &str) -> bool {
    match signer {
        Standing::Founder | Standing::Officer => true,
        Standing::Steward => role != Role::Officer.wire(),
        Standing::None => false,
    }
}

/// Outrank to replace (D46, SPEC §7.5a; Java `WarrantRules.replaceRefusal`): why a newer grant for
/// a subject does not replace the counted one, or `None` when it does. It replaces only when its
/// signer stands at least as high as the counted grant's signer and may grant every role either
/// grant names; otherwise it is dropped as `outranked`, without a strike.
pub fn replace_refusal(
    older_signer: Standing,
    older_roles: &[String],
    newer_signer: Standing,
    newer_roles: &[String],
) -> Option<String> {
    if rank(newer_signer) < rank(older_signer) {
        return Some(format!(
            "outranked: a grant a {} signed is replaced only by a signer that stands as high",
            older_signer.as_str()
        ));
    }
    older_roles
        .iter()
        .chain(newer_roles.iter())
        .find(|role| !may_grant(newer_signer, role))
        .map(|role| {
            format!(
                "outranked: a {} may not grant {role}, which the grants name",
                newer_signer.as_str()
            )
        })
}

/// Whether a counted grant counts for an act (D65, SPEC §7.5a draft; Java
/// `WarrantRules.countsFor`): when it is live on the judge's clock `now_ms`, or when it names at
/// least one role and was live at the act's own time `act_ms`, an instant strictly before
/// `now_ms`. A grant that names no role, a revocation, counts for no act whenever stamped. An act
/// with no stamp of its own (`act_ms` `None`, or not positive) is judged as it happens.
///
/// The act's time is the physical part of its HLC stamp: a merged record's `issued`, a renewal's
/// lease stamp, a merged claim's `stamp`.
pub fn counts_for(grant: &RoleGrant, now_ms: i64, act_ms: Option<i64>) -> bool {
    if grant.live_at(now_ms) {
        return true;
    }
    act_ms.is_some_and(|act| act > 0 && act < now_ms && !grant.revokes() && grant.live_at(act))
}

/// Why a valid grant does not count from a signer of `signer` standing, or `None` when it counts
/// (Java `WarrantRules.refusal(RoleGrant, Standing)`).
pub fn grant_refusal(grant: &RoleGrant, signer: Standing) -> Option<String> {
    match signer {
        Standing::None => Some("standing: the signer has no standing".to_owned()),
        Standing::Founder | Standing::Officer => None,
        Standing::Steward => {
            if grant.names(Role::Officer.wire()) {
                Some("officer: only the founder or an officer grants officer".to_owned())
            } else if names_signer(&grant.subject, &grant.issuer) {
                Some("self: a steward never grants to itself".to_owned())
            } else {
                None
            }
        }
    }
}

/// Why a valid book does not count from a signer of `signer` standing against the officers the
/// judge counted before (Java `WarrantRules.refusal(RoleBook, Standing, List)`): a steward keeps
/// those officers and, since it names no other book, the book's own delegation keys.
pub fn book_refusal(
    book: &RoleBook,
    signer: Standing,
    superseded_officers: Option<&[String]>,
) -> Option<String> {
    refusal_of_book(
        book,
        signer,
        superseded_officers,
        book.delegation_keys_or_empty(),
    )
}

/// Why a valid book does not count against the book the judge counted before it (Java
/// `WarrantRules.refusalAfter`): a steward also keeps its delegation keys (D25).
pub fn book_refusal_after(
    book: &RoleBook,
    signer: Standing,
    superseded: Option<&RoleBook>,
) -> Option<String> {
    refusal_of_book(
        book,
        signer,
        superseded.map(|b| b.officers.as_slice()),
        superseded.map_or(&[][..], RoleBook::delegation_keys_or_empty),
    )
}

fn refusal_of_book(
    book: &RoleBook,
    signer: Standing,
    superseded_officers: Option<&[String]>,
    superseded_keys: &[String],
) -> Option<String> {
    match signer {
        Standing::None => Some("standing: the signer has no standing".to_owned()),
        Standing::Founder | Standing::Officer => None,
        Standing::Steward => {
            for (_, role) in &book.roles {
                for p in &role.grants {
                    if sensitive(p, book) {
                        return Some(format!(
                            "sensitive: a steward signs no book with the sensitive permission {}",
                            p.text()
                        ));
                    }
                }
            }
            let mut before: Vec<String> = superseded_officers.unwrap_or_default().to_vec();
            before.sort_by(|a, b| key_order(a, b));
            if book.officers != before {
                return Some(
                    "officers: a steward keeps the officers of the book it supersedes".to_owned(),
                );
            }
            let mut keys: Vec<String> = superseded_keys.to_vec();
            keys.sort_by(|a, b| key_order(a, b));
            if book.delegation_keys_or_empty() != keys.as_slice() {
                return Some(
                    "delegation keys: a steward keeps the delegation keys of the book it supersedes"
                        .to_owned(),
                );
            }
            None
        }
    }
}

/// Whether a permission is sensitive under a book (Java `WarrantRules.sensitive`): it stamps a
/// tag, names an operation, or writes into a space the book makes `closed` (`*` counts as every
/// space).
pub fn sensitive(permission: &Permission, book: &RoleBook) -> bool {
    if permission.is_operation() || permission.stamp().is_some() {
        return true;
    }
    if permission.verb() != WRITE {
        return false;
    }
    match permission.space() {
        Some(EVERY_SPACE) => {
            book.default_posture == Posture::Closed
                || book
                    .spaces
                    .iter()
                    .any(|(_, rule)| rule.posture == Posture::Closed)
        }
        Some(space) => book.posture_of(space) == Posture::Closed,
        None => false,
    }
}

/// The `aspace:roles` hint value (Java `WarrantRules.hint`): base64url without padding of the
/// canonical CBOR array of 1 to [`MAX_HINT_GRANTS`] signed grants, at most [`MAX_HINT_BYTES`],
/// never a `person:` grant (SPEC §7.5a *The join hook*).
pub fn hint(grants: &[RoleGrant]) -> Result<String, String> {
    if grants.is_empty() || grants.len() > MAX_HINT_GRANTS {
        return Err(format!(
            "the roles hint carries 1 to {MAX_HINT_GRANTS} grants: {}",
            grants.len()
        ));
    }
    if grants.iter().any(|g| g.sig.is_none()) {
        return Err("the roles hint carries signed grants only".to_owned());
    }
    if grants.iter().any(|g| is_person_subject(&g.subject)) {
        return Err("the roles hint never carries a person: grant".to_owned());
    }
    let bytes = cbor::encode(&Value::Array(
        grants.iter().map(RoleGrant::to_value).collect(),
    ));
    if bytes.len() > MAX_HINT_BYTES {
        return Err(format!(
            "the roles hint holds at most {MAX_HINT_BYTES} bytes: {}",
            bytes.len()
        ));
    }
    Ok(base64url_encode(&bytes))
}

/// Reads an `aspace:roles` hint value strictly (Java `WarrantRules.readHint`): a hint that
/// carries a `person:` grant is refused.
pub fn read_hint(value: &str) -> Result<Vec<RoleGrant>, String> {
    if value.contains('=') {
        return Err("the roles hint is unpadded base64url".to_owned());
    }
    let bytes = base64url_decode(value).ok_or("the roles hint is not base64url")?;
    if bytes.len() > MAX_HINT_BYTES {
        return Err(format!(
            "the roles hint holds at most {MAX_HINT_BYTES} bytes: {}",
            bytes.len()
        ));
    }
    let decoded =
        crate::schema::load_canonical(&bytes).ok_or("the roles hint is not canonical CBOR")?;
    let items = decoded.as_array().ok_or("the roles hint is not an array")?;
    let grants = items
        .iter()
        .map(RoleGrant::from_value)
        .collect::<Result<Vec<_>, _>>()?;
    if grants.is_empty() || grants.len() > MAX_HINT_GRANTS {
        return Err(format!(
            "the roles hint carries 1 to {MAX_HINT_GRANTS} grants: {}",
            grants.len()
        ));
    }
    if grants.iter().any(|g| g.sig.is_none()) {
        return Err("the roles hint carries signed grants only".to_owned());
    }
    if grants.iter().any(|g| is_person_subject(&g.subject)) {
        return Err("the roles hint never carries a person: grant".to_owned());
    }
    Ok(grants)
}

/// The first grants that fit the hint's bounds: four, 2 KiB (Java `GroupWarrants.fitHint`).
pub fn fit_hint(grants: &[RoleGrant]) -> Vec<RoleGrant> {
    let mut carried: Vec<RoleGrant> = grants.iter().take(MAX_HINT_GRANTS).cloned().collect();
    while !carried.is_empty() && hint(&carried).is_err() {
        carried.pop();
    }
    carried
}

/// Base64url without padding (RFC 4648 §5), as Java `Base64.getUrlEncoder().withoutPadding()`.
pub fn base64url_encode(bytes: &[u8]) -> String {
    social::base64_encode(bytes)
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

/// Base64url as Java `Base64.getUrlDecoder()` reads it (padding optional, unused bits ignored),
/// or `None`.
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.contains(['+', '/']) {
        return None;
    }
    let standard: String = text
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    social::base64_decode(&standard)
}

/// The subject that names a peer.
pub fn peer_subject(peer: &str) -> String {
    format!("{PEER_PREFIX}{peer}")
}

/// The subject that names one agent (`<peer>/<local name>`).
pub fn agent_subject(agent: &str) -> String {
    format!("{AGENT_PREFIX}{agent}")
}

/// The subject that names every peer presenting a credential under the delegation with this
/// SHA-256.
pub fn delegation_subject(hash: &[u8; 32]) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("{DELEGATION_PREFIX}{hex}")
}

/// The subject that names a person by the pair a trusted door proved (Java
/// `WarrantRules.personSubject`): `person:` and the SHA-256 hex of the UTF-8 text `issuer|sub`, so
/// no name or email reaches the replicated `warrants` space. Refuses an empty issuer or sub.
pub fn person_subject(issuer: &str, sub: &str) -> Result<String, String> {
    if issuer.is_empty() {
        return Err("a person subject needs an issuer".to_owned());
    }
    if sub.is_empty() {
        return Err("a person subject needs a sub".to_owned());
    }
    let hash = crypto::port().sha256(format!("{issuer}|{sub}").as_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{PERSON_PREFIX}{hex}"))
}

fn sha256_hex_form(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn peer_id_form(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next() == Some('z')
        && (21..=65).contains(&text.len())
        && chars.all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'I' | 'O' | 'l'))
}

/// Whether the text is `peer:<PeerID>`.
pub fn is_peer_subject(subject: &str) -> bool {
    subject.strip_prefix(PEER_PREFIX).is_some_and(peer_id_form)
}

/// Whether the text is `agent:<PeerID>/<name>` (the name 1 to 128 characters with no white
/// space, `/` or `:`, as Java's pattern `[^\s/:]{1,128}` reads it).
pub fn is_agent_subject(subject: &str) -> bool {
    let Some(agent) = subject.strip_prefix(AGENT_PREFIX) else {
        return false;
    };
    let Some((peer, name)) = agent.split_once('/') else {
        return false;
    };
    peer_id_form(peer)
        && (1..=128).contains(&name.chars().count())
        && !name
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{B}' | '\u{C}' | '\r' | '/' | ':'))
}

/// Whether the text is `delegation:<64 lower-case hex>`.
pub fn is_delegation_subject(subject: &str) -> bool {
    subject
        .strip_prefix(DELEGATION_PREFIX)
        .is_some_and(sha256_hex_form)
}

/// Whether the text is `person:<64 lower-case hex>` (Java `WarrantRules.isPersonSubject`): a
/// subject that is looked up only, names custom roles only, and never acts, signs or rides the
/// `aspace:roles` hint.
pub fn is_person_subject(subject: &str) -> bool {
    subject
        .strip_prefix(PERSON_PREFIX)
        .is_some_and(sha256_hex_form)
}

/// Whether the text is a subject of one of the four forms.
pub fn is_subject(subject: &str) -> bool {
    is_peer_subject(subject)
        || is_agent_subject(subject)
        || is_delegation_subject(subject)
        || is_person_subject(subject)
}

/// Whether a person grant's role counts under a book (SPEC §7.5a draft; Java
/// `WarrantRules.personRole`): the book defines it as a custom role that carries no permission.
/// A built-in role never does (a person grant naming one is undecodable), and a role that
/// carries a permission never counts for a person, whatever book named it when the grant was
/// signed. `None` (no counted book yet) counts no role.
pub fn person_role(role: &str, book: Option<&RoleBook>) -> bool {
    Role::parse(role).is_none()
        && book
            .and_then(|book| book.role(role))
            .is_some_and(|custom| custom.grants.is_empty())
}

/// Whether a subject names the peer or one of its agents.
pub fn names_signer(subject: &str, peer: &str) -> bool {
    subject == peer_subject(peer)
        || subject
            .strip_prefix(AGENT_PREFIX)
            .and_then(|agent| agent.strip_prefix(peer))
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The peer of an agent id (`<peer>/<local name>`), or the text itself for a bare peer.
pub fn peer_of(agent: &str) -> &str {
    agent.split_once('/').map_or(agent, |(peer, _)| peer)
}

/// A book or grant signed by `identity` for its own records: the record's issuer and key are the
/// identity's. A convenience for writers; the records are built with [`RoleBook::new`] and
/// [`RoleGrant::new`] and signed with their `signed` methods.
pub fn issuer_of(identity: &Identity) -> (String, Vec<u8>) {
    (
        identity.peer_id().to_owned(),
        identity.public_raw().to_vec(),
    )
}

/// The delegation a delegated credential proves for its holder (Java
/// `JoinCredentials.provenDelegation`, AZ-J-09, D25): the credential is a `d1:` delegated
/// credential read strictly, its delegation names the group and verifies under the key that
/// signed it (the founder or any other key: the judge decides at each decision whether that
/// signer counts), and its invite key signed `candidate`. Returned whatever the expiry; `None`
/// otherwise. The caller still refuses a delegation the group revoked.
pub fn proven_delegation(
    credential: &str,
    candidate: &str,
    group: &str,
    founder: &str,
) -> Option<ProvedDelegation> {
    let trimmed = credential.trim_matches(|c: char| c <= ' ');
    let encoded = trimmed.strip_prefix(social::DELEGATED_PREFIX)?;
    let bytes = social::base64_decode(encoded)?;
    let map = crate::schema::decode_map(&bytes, "JoinCredentials.DelegatedCredential")?;
    let delegation = social::Delegation::from_map(map.get("delegation")?.as_map()?)?;
    let signature = map.get("signature")?.as_bytes()?;
    if delegation.founder_key.len() != crypto::KEY_LENGTH
        || delegation.invite_key.len() != crypto::KEY_LENGTH
        || delegation.group != group
    {
        return None;
    }
    let view = cbor::encode(&Value::Map(social::delegation_view(
        &delegation.invite_key,
        &delegation.group,
        delegation.not_after_millis,
        &delegation.label,
    )));
    if !Identity::verify(&delegation.founder_key, &view, &delegation.signature) {
        return None;
    }
    let candidate_view = cbor::encode(&Value::Map(social::credential_view(candidate, group)));
    if !Identity::verify(&delegation.invite_key, &candidate_view, signature) {
        return None;
    }
    let hash = crypto::port().sha256(&delegation.to_cbor());
    let by_founder = ids::derive_id(&delegation.founder_key) == founder;
    let key_hex: String = delegation
        .founder_key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(ProvedDelegation {
        subject: delegation_subject(&hash),
        hash,
        not_after_ms: delegation.not_after_millis,
        signer_key_hex: (!by_founder).then_some(key_hex),
    })
}
