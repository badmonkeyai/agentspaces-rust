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

//! The two reserved records of the `warrants` space (SPEC §7.5a), ports of Java `RoleBook` and
//! `RoleGrant`: read strictly from their canonical CBOR ([`RoleBook::read`], [`RoleGrant::read`]),
//! written byte for byte as Java writes them ([`RoleBook::encode`], [`RoleGrant::encode`]), and
//! signed under the label `aspace-warrants-v1` over the encoding without `sig`.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::cbor::{self, Map, Value};
use crate::hlc::Stamp;
use crate::identity::Identity;
use crate::ids;
use crate::schema::units;
use crate::time;

use super::permission::{self, Fields, Permission, key_order, valid_space};
use super::{
    MAX_DRIFT_MILLIS, MAX_GRANT_LIFETIME_MILLIS, Posture, Role, SIGNING_LABEL, SPACE,
    is_agent_subject, is_delegation_subject, is_peer_subject, is_person_subject, is_subject,
    valid_role_name,
};

/// The most officers a book lists.
pub const MAX_OFFICERS: usize = 4;
/// The most custom roles a book defines.
pub const MAX_ROLES: usize = 32;
/// The most permissions one custom role holds.
pub const MAX_PERMISSIONS: usize = 64;
/// The most spaces a book names.
pub const MAX_SPACES: usize = 128;
/// The most attested tags one space lists.
pub const MAX_ATTESTED: usize = 16;
/// The longest `say` of a custom role, in UTF-16 units.
pub const MAX_SAY: usize = 200;
/// The most delegation keys a book trusts (D25).
pub const MAX_DELEGATION_KEYS: usize = 8;
/// The largest canonical encoding of a book, in bytes (32 KiB).
pub const MAX_BOOK_BYTES: usize = 32 * 1024;
/// The most roles one grant names.
pub const MAX_GRANT_ROLES: usize = 8;

/// A custom role of a book: one plain sentence and its permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRole {
    /// What a review shows, at most [`MAX_SAY`] characters; may be empty.
    pub say: String,
    /// The permissions, at most [`MAX_PERMISSIONS`], distinct, none on `warrants`.
    pub grants: Vec<Permission>,
}

impl CustomRole {
    /// A custom role, or why Java's constructor refuses it.
    pub fn new(say: &str, grants: Vec<Permission>) -> Result<CustomRole, String> {
        if units(say) > MAX_SAY {
            return Err(format!("role.say is at most {MAX_SAY} characters"));
        }
        if grants.len() > MAX_PERMISSIONS {
            return Err(format!(
                "role.grants holds at most {MAX_PERMISSIONS} permissions"
            ));
        }
        let mut seen = BTreeSet::new();
        for p in &grants {
            if !seen.insert(p.text()) {
                return Err(format!("role.grants holds a permission twice: {p}"));
            }
            if p.space() == Some(SPACE) {
                return Err(format!("a custom role holds no right on {SPACE}: {p}"));
            }
        }
        Ok(CustomRole {
            say: say.to_owned(),
            grants,
        })
    }

    fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(2);
        map.insert("say", self.say.as_str());
        map.insert(
            "grants",
            Value::Array(self.grants.iter().map(Permission::to_value).collect()),
        );
        Value::Map(map)
    }

    fn from_value(value: &Value) -> Result<CustomRole, String> {
        let map = value.as_map().ok_or("a role is a map")?;
        let mut fields = Fields::new(map);
        let say = fields.text("say")?.to_owned();
        let grants = fields
            .required("grants")?
            .as_array()
            .ok_or("role.grants is not a list")?
            .iter()
            .map(Permission::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        fields.end()?;
        CustomRole::new(&say, grants)
    }
}

/// A space's rule in a book: its posture and the tags whose presence is a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRule {
    /// The space's posture.
    pub posture: Posture,
    /// The attested tag keys, 1 to [`MAX_ATTESTED`] in canonical order, or `None`.
    pub attested: Option<Vec<String>>,
}

impl SpaceRule {
    /// A space rule; `attested` is put in canonical order, or refused as Java refuses it.
    pub fn new(posture: Posture, attested: Option<Vec<String>>) -> Result<SpaceRule, String> {
        let attested = match attested {
            Some(tags) => Some(permission::canonical_tags(tags, "space.attested")?),
            None => None,
        };
        Ok(SpaceRule { posture, attested })
    }

    fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(2);
        map.insert("posture", self.posture.wire());
        if let Some(attested) = &self.attested {
            map.insert(
                "attested",
                Value::Array(attested.iter().map(|t| Value::from(t.as_str())).collect()),
            );
        }
        Value::Map(map)
    }

    fn from_value(value: &Value) -> Result<SpaceRule, String> {
        let map = value.as_map().ok_or("a space rule is a map")?;
        let mut fields = Fields::new(map);
        let posture = Posture::parse(fields.text("posture")?)
            .ok_or("a posture is open, guarded or closed")?;
        let attested = fields.optional_texts("attested")?;
        fields.end()?;
        let rule = SpaceRule::new(posture, attested.clone())?;
        if rule.attested != attested {
            return Err("space.attested is not in canonical order".to_owned());
        }
        Ok(rule)
    }
}

/// An instant as Java's `Instant` holds it: epoch milliseconds and the nanoseconds below them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: i128,
}

impl Instant {
    /// The instant of epoch milliseconds.
    pub fn from_millis(millis: i64) -> Instant {
        Instant {
            nanos: i128::from(millis) * 1_000_000,
        }
    }

    /// Reads `java.time.Instant` text in its canonical form, or `None`.
    pub fn parse(text: &str) -> Option<Instant> {
        if !time::is_canonical_instant(text) {
            return None;
        }
        let millis = time::parse_instant_millis(text).ok()?;
        let sub = match text.strip_suffix('Z').and_then(|b| b.split_once('.')) {
            Some((_, fraction)) if fraction.len() > 3 => {
                // nanoseconds below the millisecond: digits 4 to 9 of the fraction
                let rest = format!("{:0<6}", &fraction[3..]);
                rest.parse::<i128>().ok()?
            }
            _ => 0,
        };
        Some(Instant {
            nanos: i128::from(millis) * 1_000_000 + sub,
        })
    }

    /// The epoch milliseconds, rounded down (Java `toEpochMilli`).
    pub fn millis(self) -> i64 {
        i64::try_from(self.nanos.div_euclid(1_000_000)).unwrap_or(i64::MAX)
    }

    /// The instant `millis` later.
    pub fn plus_millis(self, millis: i64) -> Instant {
        Instant {
            nanos: self.nanos + i128::from(millis) * 1_000_000,
        }
    }

    /// The canonical text, as `Instant.toString` prints it.
    pub fn text(self) -> String {
        let millis = self.millis();
        let sub = self.nanos.rem_euclid(1_000_000);
        let base = time::instant_iso(millis);
        if sub == 0 {
            return base;
        }
        // Rebuild the fraction to nanoseconds, then drop trailing zero groups of three.
        let body = base.strip_suffix('Z').unwrap_or(&base);
        let (whole, ms) = match body.split_once('.') {
            Some((whole, ms)) => (whole.to_owned(), ms.to_owned()),
            None => (body.to_owned(), "000".to_owned()),
        };
        let mut fraction = format!("{ms}{sub:06}");
        while fraction.ends_with("000") {
            fraction.truncate(fraction.len() - 3);
        }
        format!("{whole}.{fraction}Z")
    }
}

/// The role book of a warranted group (Java `RoleBook`): its custom roles, officers, each space's
/// posture and attested tags, the default posture, and the delegation signer keys it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBook {
    /// The group the book governs.
    pub group: String,
    /// The book's version, at least 1.
    pub version: i64,
    /// The signer's HLC stamp when it wrote the book (canonical text).
    pub issued_at: String,
    /// The posture of a space the book names none for (`default` on the wire).
    pub default_posture: Posture,
    /// The subjects that may hold `officer` beside the founder, in canonical order.
    pub officers: Vec<String>,
    /// The custom roles, by name, in canonical key order.
    pub roles: Vec<(String, CustomRole)>,
    /// The spaces' rules, by name, in canonical key order.
    pub spaces: Vec<(String, SpaceRule)>,
    /// The delegation signer keys the group trusts (64 lower-case hex each), or `None`.
    pub delegation_keys: Option<Vec<String>>,
    /// The signing peer.
    pub issuer: String,
    /// The signing peer's raw Ed25519 key.
    pub issuer_key: Vec<u8>,
    /// The detached signature, or `None` on a book about to be signed.
    pub sig: Option<Vec<u8>>,
}

impl RoleBook {
    /// A book that keeps every rule of Java's constructor, with its lists and maps put in
    /// canonical order, or why it is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        group: &str,
        version: i64,
        issued_at: &str,
        default_posture: Posture,
        officers: Vec<String>,
        roles: Vec<(String, CustomRole)>,
        spaces: Vec<(String, SpaceRule)>,
        delegation_keys: Option<Vec<String>>,
        issuer: &str,
        issuer_key: &[u8],
        sig: Option<Vec<u8>>,
    ) -> Result<RoleBook, String> {
        if group.is_empty() {
            return Err("book.group is empty".to_owned());
        }
        if version < 1 {
            return Err(format!("book.version is at least 1: {version}"));
        }
        if Stamp::parse(issued_at).is_none() {
            return Err("book.issuedAt is not a stamp".to_owned());
        }
        if officers.len() > MAX_OFFICERS {
            return Err(format!(
                "book.officers lists at most {MAX_OFFICERS} subjects: {}",
                officers.len()
            ));
        }
        let mut officers = officers;
        officers.sort_by(|a, b| key_order(a, b));
        for (i, officer) in officers.iter().enumerate() {
            if !(is_peer_subject(officer) || is_agent_subject(officer)) {
                return Err(format!(
                    "book.officers names peer: or agent: subjects only: {officer}"
                ));
            }
            if i > 0 && officers[i - 1] == *officer {
                return Err(format!("book.officers names a subject twice: {officer}"));
            }
        }
        if roles.len() > MAX_ROLES {
            return Err(format!("book.roles defines at most {MAX_ROLES} roles"));
        }
        let mut roles = roles;
        roles.sort_by(|a, b| key_order(&a.0, &b.0));
        for (i, (name, _)) in roles.iter().enumerate() {
            if !valid_role_name(name) {
                return Err(format!("book.roles has a malformed role name: {name}"));
            }
            if super::Role::parse(name).is_some() {
                return Err(format!(
                    "book.roles cannot redefine the built-in role {name}"
                ));
            }
            if i > 0 && roles[i - 1].0 == *name {
                return Err(format!("book.roles names a role twice: {name}"));
            }
        }
        if spaces.len() > MAX_SPACES {
            return Err(format!("book.spaces names at most {MAX_SPACES} spaces"));
        }
        let mut spaces = spaces;
        spaces.sort_by(|a, b| key_order(&a.0, &b.0));
        for (i, (name, _)) in spaces.iter().enumerate() {
            if !valid_space(name) {
                return Err(format!("book.spaces has a malformed space name: {name}"));
            }
            if name == SPACE {
                return Err(format!("book.spaces cannot set the rules of {SPACE}"));
            }
            if i > 0 && spaces[i - 1].0 == *name {
                return Err(format!("book.spaces names a space twice: {name}"));
            }
        }
        let delegation_keys = match delegation_keys {
            Some(mut keys) => {
                if keys.is_empty() || keys.len() > MAX_DELEGATION_KEYS {
                    return Err(format!(
                        "book.delegationKeys lists 1 to {MAX_DELEGATION_KEYS} keys when present"
                    ));
                }
                keys.sort_by(|a, b| key_order(a, b));
                for (i, key) in keys.iter().enumerate() {
                    if key.len() != 64
                        || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        return Err(format!(
                            "book.delegationKeys names raw Ed25519 keys as 64 lower-case hex characters: {key}"
                        ));
                    }
                    if i > 0 && keys[i - 1] == *key {
                        return Err(format!("book.delegationKeys names a key twice: {key}"));
                    }
                }
                Some(keys)
            }
            None => None,
        };
        check_key(issuer, issuer_key, sig.as_deref(), "book")?;
        Ok(RoleBook {
            group: group.to_owned(),
            version,
            issued_at: issued_at.to_owned(),
            default_posture,
            officers,
            roles,
            spaces,
            delegation_keys,
            issuer: issuer.to_owned(),
            issuer_key: issuer_key.to_vec(),
            sig,
        })
    }

    /// The posture of a space under this book: its own, else the default.
    pub fn posture_of(&self, space: &str) -> Posture {
        self.rule(space)
            .map_or(self.default_posture, |rule| rule.posture)
    }

    /// The attested tags of a space under this book; empty when it lists none.
    pub fn attested_of(&self, space: &str) -> &[String] {
        self.rule(space)
            .and_then(|rule| rule.attested.as_deref())
            .unwrap_or_default()
    }

    /// A space's own rule.
    pub fn rule(&self, space: &str) -> Option<&SpaceRule> {
        self.spaces
            .iter()
            .find(|(name, _)| name == space)
            .map(|(_, rule)| rule)
    }

    /// A custom role by name.
    pub fn role(&self, name: &str) -> Option<&CustomRole> {
        self.roles
            .iter()
            .find(|(role, _)| role == name)
            .map(|(_, role)| role)
    }

    /// Whether the book trusts a key to sign delegations (D25).
    pub fn trusts_delegation_key(&self, key_hex: &str) -> bool {
        self.delegation_keys
            .as_ref()
            .is_some_and(|keys| keys.iter().any(|key| key == key_hex))
    }

    /// The delegation keys the book trusts; empty when it names none.
    pub fn delegation_keys_or_empty(&self) -> &[String] {
        self.delegation_keys.as_deref().unwrap_or_default()
    }

    /// Whether the book lists the subject among its officers.
    pub fn lists(&self, subject: &str) -> bool {
        self.officers.iter().any(|officer| officer == subject)
    }

    /// The record as Java writes it, in its declared field order.
    pub fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(12);
        map.insert("v", 1);
        map.insert("group", self.group.as_str());
        map.insert("version", self.version);
        map.insert("issuedAt", self.issued_at.as_str());
        map.insert("default", self.default_posture.wire());
        map.insert("officers", texts(&self.officers));
        let mut roles = Map::with_capacity(self.roles.len());
        for (name, role) in &self.roles {
            roles.insert(name.as_str(), role.to_value());
        }
        map.insert("roles", Value::Map(roles));
        let mut spaces = Map::with_capacity(self.spaces.len());
        for (name, rule) in &self.spaces {
            spaces.insert(name.as_str(), rule.to_value());
        }
        map.insert("spaces", Value::Map(spaces));
        if let Some(keys) = &self.delegation_keys {
            map.insert("delegationKeys", texts(keys));
        }
        map.insert("issuer", self.issuer.as_str());
        map.insert("issuerKey", self.issuer_key.as_slice());
        if let Some(sig) = &self.sig {
            map.insert("sig", sig.as_slice());
        }
        Value::Map(map)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    /// The bytes the issuer signs: the label and the encoding without `sig`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.sig = None;
        labelled(&unsigned.encode())
    }

    /// Whether the book carries a signature that verifies under its `issuerKey`.
    pub fn verifies(&self) -> bool {
        self.sig
            .as_deref()
            .is_some_and(|sig| Identity::verify(&self.issuer_key, &self.signing_bytes(), sig))
    }

    /// This book signed by `issuer`, whose key must be the book's `issuerKey`.
    pub fn signed(mut self, issuer: &Identity) -> RoleBook {
        self.sig = None;
        let sig = issuer.sign(&self.signing_bytes());
        self.sig = Some(sig.to_vec());
        self
    }

    /// Reads a book strictly (Java `RoleBook.read`): at most [`MAX_BOOK_BYTES`] bytes, one item
    /// in the wire encoding that re-encodes to exactly those bytes, with every field in order
    /// and every rule of the record.
    pub fn read(bytes: &[u8]) -> Result<RoleBook, String> {
        if bytes.len() > MAX_BOOK_BYTES {
            return Err(format!(
                "a role book encodes to at most {MAX_BOOK_BYTES} bytes: {}",
                bytes.len()
            ));
        }
        let value = crate::schema::load_canonical(bytes).ok_or("not canonical CBOR")?;
        RoleBook::from_value(&value)
    }

    /// The record of a decoded value, strictly.
    pub fn from_value(value: &Value) -> Result<RoleBook, String> {
        let map = value.as_map().ok_or("a role book is a map")?;
        let mut fields = Fields::new(map);
        if fields.int("v")? != 1 {
            return Err("book.v is 1".to_owned());
        }
        let group = fields.text("group")?;
        let version = fields.int("version")?;
        let issued_at = fields.text("issuedAt")?;
        let default_posture =
            Posture::parse(fields.text("default")?).ok_or("book.default is not a posture")?;
        let officers = fields.texts("officers")?;
        let roles_map = fields
            .required("roles")?
            .as_map()
            .ok_or("book.roles is not a map")?;
        let spaces_map = fields
            .required("spaces")?
            .as_map()
            .ok_or("book.spaces is not a map")?;
        let delegation_keys = fields.optional_texts("delegationKeys")?;
        let issuer = fields.text("issuer")?;
        let issuer_key = fields.bytes("issuerKey")?;
        let sig = match fields.optional("sig")? {
            Some(value) => Some(value.as_bytes().ok_or("book.sig is not bytes")?.to_vec()),
            None => None,
        };
        fields.end()?;
        let mut roles = Vec::with_capacity(roles_map.len());
        for (key, value) in roles_map {
            let name = key.as_str().ok_or("a role name is not text")?;
            roles.push((name.to_owned(), CustomRole::from_value(value)?));
        }
        let mut spaces = Vec::with_capacity(spaces_map.len());
        for (key, value) in spaces_map {
            let name = key.as_str().ok_or("a space name is not text")?;
            spaces.push((name.to_owned(), SpaceRule::from_value(value)?));
        }
        let book = RoleBook::new(
            group,
            version,
            issued_at,
            default_posture,
            officers,
            roles,
            spaces,
            delegation_keys,
            issuer,
            issuer_key,
            sig,
        )?;
        // Java sorts what its constructor receives; the canonical-bytes rule then refuses a record
        // that was not written in that order.
        if book.to_value() != *value {
            return Err("the book is not in canonical order".to_owned());
        }
        if book.encode().len() > MAX_BOOK_BYTES {
            return Err(format!(
                "a role book encodes to at most {MAX_BOOK_BYTES} bytes"
            ));
        }
        Ok(book)
    }

    /// Java `RoleBook.NEWEST`: the higher version, then the later `issuedAt`, then the greater
    /// issuer (UTF-8, bytewise), then the greater signature (bytewise unsigned).
    pub fn newest_order(a: &RoleBook, b: &RoleBook) -> Ordering {
        a.version
            .cmp(&b.version)
            .then_with(|| stamp_order(&a.issued_at, &b.issued_at))
            .then_with(|| a.issuer.as_bytes().cmp(b.issuer.as_bytes()))
            .then_with(|| {
                a.sig
                    .as_deref()
                    .unwrap_or_default()
                    .cmp(b.sig.as_deref().unwrap_or_default())
            })
    }
}

/// A role grant (Java `RoleGrant`): a signed statement that a subject holds some roles from
/// `notBefore` until `notAfter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleGrant {
    /// The group the grant is made in.
    pub group: String,
    /// `peer:<PeerID>`, `agent:<AgentID>` or `delegation:<sha-256 hex>`.
    pub subject: String,
    /// The roles, at most [`MAX_GRANT_ROLES`], in canonical order; empty revokes.
    pub roles: Vec<String>,
    /// The role book version the signer read (0 before any).
    pub book: i64,
    /// The grant's version for its subject, at least 1.
    pub version: i64,
    /// The signer's HLC stamp when it wrote the grant (canonical text).
    pub issued_at: String,
    /// From when the grant counts.
    pub not_before: Instant,
    /// Until when it counts.
    pub not_after: Instant,
    /// The signing peer.
    pub issuer: String,
    /// The signing peer's raw Ed25519 key.
    pub issuer_key: Vec<u8>,
    /// The detached signature, or `None` on a grant about to be signed.
    pub sig: Option<Vec<u8>>,
}

impl RoleGrant {
    /// A grant that keeps every rule of Java's constructor, its roles in canonical order, or why
    /// it is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        group: &str,
        subject: &str,
        roles: Vec<String>,
        book: i64,
        version: i64,
        issued_at: &str,
        not_before: Instant,
        not_after: Instant,
        issuer: &str,
        issuer_key: &[u8],
        sig: Option<Vec<u8>>,
    ) -> Result<RoleGrant, String> {
        if group.is_empty() {
            return Err("grant.group is empty".to_owned());
        }
        if !is_subject(subject) {
            return Err(format!(
                "grant.subject is peer:<PeerID>, agent:<AgentID>, delegation:<sha-256 hex> or person:<sha-256 hex>: {subject}"
            ));
        }
        if roles.len() > MAX_GRANT_ROLES {
            return Err(format!("grant.roles names at most {MAX_GRANT_ROLES} roles"));
        }
        let mut roles = roles;
        roles.sort_by(|a, b| key_order(a, b));
        for (i, role) in roles.iter().enumerate() {
            if !valid_role_name(role) {
                return Err(format!("grant.roles has a malformed role name: {role}"));
            }
            if i > 0 && roles[i - 1] == *role {
                return Err(format!("grant.roles names a role twice: {role}"));
            }
        }
        if roles.iter().any(|r| r == "officer") && is_delegation_subject(subject) {
            return Err("an officer is a peer: or agent: subject, never a delegation".to_owned());
        }
        if is_person_subject(subject)
            && let Some(role) = roles.iter().find(|r| Role::parse(r).is_some())
        {
            return Err(format!(
                "a person: subject names custom roles only, never {role}"
            ));
        }
        if book < 0 {
            return Err(format!("grant.book is at least 0: {book}"));
        }
        if version < 1 {
            return Err(format!("grant.version is at least 1: {version}"));
        }
        if Stamp::parse(issued_at).is_none() {
            return Err("grant.issuedAt is not a stamp".to_owned());
        }
        if not_after <= not_before {
            return Err("grant.notAfter is after grant.notBefore".to_owned());
        }
        if not_after > not_before.plus_millis(MAX_GRANT_LIFETIME_MILLIS) {
            return Err("grant.notAfter is at most 30 days after grant.notBefore".to_owned());
        }
        check_key(issuer, issuer_key, sig.as_deref(), "grant")?;
        Ok(RoleGrant {
            group: group.to_owned(),
            subject: subject.to_owned(),
            roles,
            book,
            version,
            issued_at: issued_at.to_owned(),
            not_before,
            not_after,
            issuer: issuer.to_owned(),
            issuer_key: issuer_key.to_vec(),
            sig,
        })
    }

    /// Whether the grant revokes: it names no role.
    pub fn revokes(&self) -> bool {
        self.roles.is_empty()
    }

    /// Whether the grant names a role.
    pub fn names(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// Whether the grant counts at `now_ms` on the judge's clock (Java `liveAt`): from
    /// `notBefore` less `MAX_DRIFT` until `notAfter` exactly.
    pub fn live_at(&self, now_ms: i64) -> bool {
        let now = Instant::from_millis(now_ms);
        now >= self.not_before.plus_millis(-MAX_DRIFT_MILLIS) && now < self.not_after
    }

    /// The record as Java writes it, in its declared field order.
    pub fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(12);
        map.insert("v", 1);
        map.insert("group", self.group.as_str());
        map.insert("subject", self.subject.as_str());
        map.insert("roles", texts(&self.roles));
        map.insert("book", self.book);
        map.insert("version", self.version);
        map.insert("issuedAt", self.issued_at.as_str());
        map.insert("notBefore", self.not_before.text());
        map.insert("notAfter", self.not_after.text());
        map.insert("issuer", self.issuer.as_str());
        map.insert("issuerKey", self.issuer_key.as_slice());
        if let Some(sig) = &self.sig {
            map.insert("sig", sig.as_slice());
        }
        Value::Map(map)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    /// The bytes the issuer signs: the label and the encoding without `sig`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.sig = None;
        labelled(&unsigned.encode())
    }

    /// Whether the grant carries a signature that verifies under its `issuerKey`.
    pub fn verifies(&self) -> bool {
        self.sig
            .as_deref()
            .is_some_and(|sig| Identity::verify(&self.issuer_key, &self.signing_bytes(), sig))
    }

    /// This grant signed by `issuer`, whose key must be the grant's `issuerKey`.
    pub fn signed(mut self, issuer: &Identity) -> RoleGrant {
        self.sig = None;
        let sig = issuer.sign(&self.signing_bytes());
        self.sig = Some(sig.to_vec());
        self
    }

    /// Reads a grant strictly (Java `RoleGrant.read`).
    pub fn read(bytes: &[u8]) -> Result<RoleGrant, String> {
        let value = crate::schema::load_canonical(bytes).ok_or("not canonical CBOR")?;
        RoleGrant::from_value(&value)
    }

    /// The record of a decoded value, strictly.
    pub fn from_value(value: &Value) -> Result<RoleGrant, String> {
        let map = value.as_map().ok_or("a role grant is a map")?;
        let mut fields = Fields::new(map);
        if fields.int("v")? != 1 {
            return Err("grant.v is 1".to_owned());
        }
        let group = fields.text("group")?;
        let subject = fields.text("subject")?;
        let roles = fields.texts("roles")?;
        let book = fields.int("book")?;
        let version = fields.int("version")?;
        let issued_at = fields.text("issuedAt")?;
        let not_before =
            Instant::parse(fields.text("notBefore")?).ok_or("grant.notBefore is not an instant")?;
        let not_after =
            Instant::parse(fields.text("notAfter")?).ok_or("grant.notAfter is not an instant")?;
        let issuer = fields.text("issuer")?;
        let issuer_key = fields.bytes("issuerKey")?;
        let sig = match fields.optional("sig")? {
            Some(value) => Some(value.as_bytes().ok_or("grant.sig is not bytes")?.to_vec()),
            None => None,
        };
        fields.end()?;
        let grant = RoleGrant::new(
            group, subject, roles, book, version, issued_at, not_before, not_after, issuer,
            issuer_key, sig,
        )?;
        if grant.to_value() != *value {
            return Err("the grant is not in canonical order".to_owned());
        }
        Ok(grant)
    }

    /// Java `RoleGrant.NEWEST`: the higher version, then the later `issuedAt`, then the greater
    /// issuer (UTF-8, bytewise), then the greater signature.
    pub fn newest_order(a: &RoleGrant, b: &RoleGrant) -> Ordering {
        a.version
            .cmp(&b.version)
            .then_with(|| stamp_order(&a.issued_at, &b.issued_at))
            .then_with(|| a.issuer.as_bytes().cmp(b.issuer.as_bytes()))
            .then_with(|| {
                a.sig
                    .as_deref()
                    .unwrap_or_default()
                    .cmp(b.sig.as_deref().unwrap_or_default())
            })
    }
}

fn stamp_order(a: &str, b: &str) -> Ordering {
    match (Stamp::parse(a), Stamp::parse(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

fn texts(items: &[String]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|item| Value::from(item.as_str()))
            .collect(),
    )
}

/// The label, then the bytes.
fn labelled(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_LABEL.len() + bytes.len());
    out.extend_from_slice(SIGNING_LABEL.as_bytes());
    out.extend_from_slice(bytes);
    out
}

/// The issuer's key hashes to the issuer, and a signature, when present, is 64 bytes.
fn check_key(
    issuer: &str,
    issuer_key: &[u8],
    sig: Option<&[u8]>,
    record: &str,
) -> Result<(), String> {
    if issuer_key.len() != 32 {
        return Err(format!("{record}.issuerKey is a raw 32-byte Ed25519 key"));
    }
    if ids::derive_id(issuer_key) != issuer {
        return Err(format!("{record}.issuerKey hashes to {record}.issuer"));
    }
    if sig.is_some_and(|sig| sig.len() != 64) {
        return Err(format!("{record}.sig is 64 bytes"));
    }
    Ok(())
}
