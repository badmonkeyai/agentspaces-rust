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

//! The warrants index, judged as Java's `WarrantsIndexTest` and `WarrantsAdmissionTest` judge
//! it: standing rooted at the founder in chains of at most four, stewards held to their rules,
//! a revoked signer's records lapsing with it, D27's closed spaces before the book, postures,
//! own or any, kinds, reserved kinds, attested tags, observers, officers, delegation subjects
//! with their expiry and their signer's trust (D25), and the verdicts on records written into
//! `warrants`.

use crate::common;

use agentspaces_wire::cbor::Map;
use agentspaces_wire::cbor_map;
use agentspaces_wire::crypto;
use agentspaces_wire::identity::Identity;
use agentspaces_wire::social;
use agentspaces_wire::warrants::{
    self, CustomRole, Instant, Permission, Posture, RoleBook, RoleGrant, SpaceRule, Standing,
    WarrantsIndex, WarrantsRecord,
};
use common::{hex, s};

/// A day in milliseconds.
const DAY: i64 = 86_400_000;

/// 2026-01-01T00:00:00Z.
const T0: i64 = 1_767_225_600_000;

fn founder() -> Identity {
    Identity::from_pkcs8(&hex("private_key_pkcs8")).expect("the golden identity")
}

fn member(name: &str) -> Identity {
    Identity::from_seed(&crypto::port().sha256(format!("warrants-index-{name}").as_bytes()))
}

fn group() -> String {
    s("founding_group_id").to_owned()
}

fn stamp(at: i64, who: &Identity) -> String {
    format!("{at}:0:{}", who.peer_id())
}

fn p(text: &str) -> Permission {
    Permission::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// A book signed by `signer`: roles `worker` (take jobs any, write results own), `reporter`
/// (read ledger), `door` (write chat own stamp subject); spaces `jobs` guarded, `ledger` closed,
/// `chat` guarded attesting `subject`, `bazaar` open.
fn book(
    signer: &Identity,
    version: i64,
    officers: &[&Identity],
    keys: Option<Vec<String>>,
) -> RoleBook {
    book_with(signer, version, officers, keys, Vec::new())
}

fn book_with(
    signer: &Identity,
    version: i64,
    officers: &[&Identity],
    keys: Option<Vec<String>>,
    extra: Vec<(String, CustomRole)>,
) -> RoleBook {
    let mut roles = vec![
        (
            "worker".to_owned(),
            CustomRole::new("Takes jobs", vec![p("take jobs any"), p("write results")]).unwrap(),
        ),
        (
            "reporter".to_owned(),
            CustomRole::new("Reads the ledger", vec![p("read ledger")]).unwrap(),
        ),
    ];
    roles.extend(extra);
    let spaces = vec![
        (
            "jobs".to_owned(),
            SpaceRule::new(Posture::Guarded, None).unwrap(),
        ),
        (
            "ledger".to_owned(),
            SpaceRule::new(Posture::Closed, None).unwrap(),
        ),
        (
            "chat".to_owned(),
            SpaceRule::new(Posture::Guarded, Some(vec!["subject".to_owned()])).unwrap(),
        ),
        (
            "bazaar".to_owned(),
            SpaceRule::new(Posture::Open, None).unwrap(),
        ),
    ];
    RoleBook::new(
        &group(),
        version,
        &stamp(T0 + version, signer),
        Posture::Guarded,
        officers
            .iter()
            .map(|o| warrants::peer_subject(o.peer_id()))
            .collect(),
        roles,
        spaces,
        keys,
        signer.peer_id(),
        signer.public_raw(),
        None,
    )
    .expect("a valid book")
    .signed(signer)
}

fn grant_at(
    signer: &Identity,
    subject: &str,
    roles: &[&str],
    version: i64,
    not_before: i64,
    lifetime: i64,
) -> RoleGrant {
    RoleGrant::new(
        &group(),
        subject,
        roles.iter().map(|r| (*r).to_owned()).collect(),
        1,
        version,
        &stamp(not_before + version, signer),
        Instant::from_millis(not_before),
        Instant::from_millis(not_before + lifetime),
        signer.peer_id(),
        signer.public_raw(),
        None,
    )
    .expect("a valid grant")
    .signed(signer)
}

fn grant(signer: &Identity, subject: &str, roles: &[&str], version: i64) -> RoleGrant {
    grant_at(signer, subject, roles, version, T0, 7 * DAY)
}

fn peer(who: &Identity) -> String {
    warrants::peer_subject(who.peer_id())
}

fn agent(who: &Identity) -> String {
    who.agent("worker")
}

fn index() -> WarrantsIndex {
    WarrantsIndex::new(&group(), founder().peer_id())
}

fn none() -> Map {
    Map::new()
}

const NOW: i64 = T0 + 3_600_000;

#[test]
fn every_space_is_closed_until_the_book_counts_then_the_book_judges() {
    let f = founder();
    let m = member("m");
    let mut index = index();
    let refused = index.judge(
        &agent(&m),
        "write",
        "jobs",
        Some("com.acme.Job#v1"),
        true,
        &none(),
        NOW,
    );
    assert!(!refused.permitted);
    assert_eq!(refused.reason.as_deref(), Some("no-book"));
    assert!(refused.explain.contains("(D27)"), "{}", refused.explain);
    assert!(
        refused.explain.contains("posture closed"),
        "{}",
        refused.explain
    );
    let read = index.judge(&agent(&m), "read", "jobs", None, false, &none(), NOW);
    assert!(!read.permitted, "reads are closed too");
    assert!(
        index
            .judge(
                &f.agent("console"),
                "write",
                "jobs",
                None,
                true,
                &none(),
                NOW
            )
            .permitted
    );
    let before = index.changes();
    assert_eq!(
        index.offer_book(&book(&f, 1, &[], None), NOW),
        warrants::Offer::Added
    );
    assert!(index.changes() > before, "the book moves the view");
    assert!(
        index
            .judge(&agent(&m), "write", "jobs", None, true, &none(), NOW)
            .permitted
    );
    assert!(
        index
            .judge(&agent(&m), "read", "jobs", None, false, &none(), NOW)
            .permitted
    );
    let ledger = index.judge(&agent(&m), "write", "ledger", None, true, &none(), NOW);
    assert_eq!(ledger.reason.as_deref(), Some("no-grant"));
    assert!(
        ledger
            .explain
            .starts_with("write ledger own needs role officer; posture closed"),
        "{}",
        ledger.explain
    );
    // Postures: guarded takes own only, open takes any.
    let other = index.judge(&agent(&m), "take", "jobs", None, false, &none(), NOW);
    assert_eq!(other.reason.as_deref(), Some("no-grant"));
    assert!(
        other.explain.contains("role officer or worker"),
        "{}",
        other.explain
    );
    assert!(
        index
            .judge(&agent(&m), "take", "jobs", None, true, &none(), NOW)
            .permitted
    );
    assert!(
        index
            .judge(&agent(&m), "take", "bazaar", None, false, &none(), NOW)
            .permitted
    );
    // A reserved kind needs a permission naming it.
    let reserved = index.judge(
        &agent(&m),
        "write",
        "jobs",
        Some(warrants::GRANT_TYPE),
        true,
        &none(),
        NOW,
    );
    assert_eq!(reserved.reason.as_deref(), Some("kind"));
}

#[test]
fn roles_add_rights_and_observers_only_read() {
    let f = founder();
    let (w, r, o) = (member("w"), member("r"), member("o"));
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), NOW);
    index.offer_grant(&grant(&f, &peer(&w), &["worker"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&r), &["reporter"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&o), &["observer"], 1), NOW, true);
    let take = index.judge(
        &agent(&w),
        "take",
        "jobs",
        Some("com.acme.Job#v1"),
        false,
        &none(),
        NOW,
    );
    assert!(take.permitted, "{}", take.explain);
    assert_eq!(take.explain, "allowed by take jobs any (roles worker)");
    assert!(
        index
            .judge(&agent(&r), "read", "ledger", None, false, &none(), NOW)
            .permitted
    );
    assert!(
        !index
            .judge(&agent(&w), "read", "ledger", None, false, &none(), NOW)
            .permitted
    );
    assert!(
        index
            .judge(&agent(&o), "read", "jobs", None, false, &none(), NOW)
            .permitted
    );
    let write = index.judge(&agent(&o), "write", "jobs", None, true, &none(), NOW);
    assert!(!write.permitted);
    assert!(write.explain.contains("observer only"), "{}", write.explain);
    assert_eq!(
        index.roles(&agent(&o), NOW).into_iter().collect::<Vec<_>>(),
        ["observer"]
    );
    assert_eq!(
        index.roles(&agent(&w), NOW).into_iter().collect::<Vec<_>>(),
        ["member", "worker"]
    );
    assert!(index.roles(&f.agent("x"), NOW).contains("officer"));
    // The SPACE_READ question of an authorizer.
    assert_eq!(
        index.authorizes(&agent(&r), "SPACE_READ", "ledger", NOW),
        Some(true)
    );
    assert_eq!(
        index.authorizes(&agent(&w), "SPACE_READ", "ledger", NOW),
        Some(false)
    );
    assert_eq!(index.authorizes(&agent(&w), "SPACE_READ", "", NOW), None);
    assert_eq!(index.authorizes(&agent(&w), "VOTE", "x", NOW), None);
}

#[test]
fn an_attested_tag_needs_its_stamp() {
    let f = founder();
    let (d, m) = (member("door"), member("plain"));
    let mut index = index();
    let door = (
        "door".to_owned(),
        CustomRole::new("Stamps people", vec![p("write chat stamp subject")]).unwrap(),
    );
    index.offer_book(&book_with(&f, 1, &[], None, vec![door]), NOW);
    index.offer_grant(&grant(&f, &peer(&d), &["door"], 1), NOW, true);
    let tagged = cbor_map! { "subject" => "alice" }.into_map().unwrap();
    let forged = index.judge(&agent(&m), "write", "chat", None, true, &tagged, NOW);
    assert_eq!(forged.reason.as_deref(), Some("stamp"));
    assert!(
        forged
            .explain
            .starts_with("write chat own stamp subject needs role door or officer"),
        "{}",
        forged.explain
    );
    assert!(
        index
            .judge(&agent(&m), "write", "chat", None, true, &none(), NOW)
            .permitted
    );
    assert!(
        index
            .judge(&agent(&d), "write", "chat", None, true, &tagged, NOW)
            .permitted
    );
}

#[test]
fn standing_roots_at_the_founder_and_a_revoked_signer_lapses_with_its_records() {
    let f = founder();
    let (o, st, s2, x) = (
        member("officer"),
        member("steward"),
        member("s2"),
        member("x"),
    );
    let mut index = index();
    index.offer_book(&book(&f, 1, &[&o], None), NOW);
    index.offer_grant(&grant(&f, &peer(&o), &["officer"], 1), NOW, true);
    assert_eq!(index.standing(o.peer_id(), NOW), Standing::Officer);
    assert!(index.is_officer(&agent(&o), NOW));
    index.offer_grant(&grant(&o, &peer(&st), &["steward"], 1), NOW, true);
    assert_eq!(index.standing(st.peer_id(), NOW), Standing::Steward);
    // A steward grants steward to another, never officer and never itself.
    index.offer_grant(&grant(&st, &peer(&s2), &["steward"], 1), NOW, true);
    index.offer_grant(&grant(&st, &peer(&x), &["officer"], 1), NOW, true);
    index.offer_grant(&grant(&st, &peer(&st), &["worker"], 2), NOW, true);
    assert_eq!(index.standing(s2.peer_id(), NOW), Standing::Steward);
    assert_eq!(index.standing(x.peer_id(), NOW), Standing::None);
    assert!(index.grant(&peer(&x), NOW).is_none());
    assert_eq!(index.grant(&peer(&st), NOW).unwrap().roles, ["steward"]);
    // An officer grant the book does not list gives no officer.
    index.offer_grant(&grant(&f, &peer(&x), &["officer"], 1), NOW, true);
    assert!(!index.is_officer(&agent(&x), NOW));
    // A signer without standing signs nothing that counts, whatever its version.
    let thief = member("thief");
    index.offer_book(&book(&thief, 1 << 40, &[&thief], None), NOW);
    assert_eq!(index.book_version(NOW), 1);
    // The founder revokes the officer: the officer's steward and the steward's steward lapse.
    index.offer_grant(&grant(&f, &peer(&o), &[], 2), NOW, true);
    assert_eq!(index.standing(o.peer_id(), NOW), Standing::None);
    assert_eq!(index.standing(st.peer_id(), NOW), Standing::None);
    assert_eq!(index.standing(s2.peer_id(), NOW), Standing::None);
    let refused = index.judge(&agent(&st), "take", "jobs", None, false, &none(), NOW);
    assert_eq!(refused.reason.as_deref(), Some("standing"));
    assert!(
        refused.explain.contains("which has no standing"),
        "{}",
        refused.explain
    );
    // A revocation of the peer by the group ends its standing too.
    let mut index2 = self::index();
    index2.offer_book(&book(&f, 1, &[&o], None), NOW);
    index2.offer_grant(&grant(&f, &peer(&o), &["officer"], 1), NOW, true);
    index2.note_revoked(o.peer_id(), NOW);
    assert_eq!(index2.standing(o.peer_id(), NOW), Standing::None);
}

#[test]
fn a_chain_longer_than_four_grants_gives_no_standing() {
    let f = founder();
    let chain: Vec<Identity> = (0..6).map(|i| member(&format!("chain-{i}"))).collect();
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), NOW);
    let mut signer = &f;
    for (i, next) in chain.iter().enumerate() {
        index.offer_grant(&grant(signer, &peer(next), &["steward"], 1), NOW, true);
        let _ = i;
        signer = next;
    }
    for (i, who) in chain.iter().enumerate() {
        let expected = if i < warrants::MAX_CHAIN {
            Standing::Steward
        } else {
            Standing::None
        };
        assert_eq!(index.standing(who.peer_id(), NOW), expected, "link {i}");
    }
}

#[test]
fn a_grant_lives_from_not_before_less_the_drift_until_not_after_exactly() {
    let f = founder();
    let w = member("w");
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), T0);
    let start = T0 + DAY;
    index.offer_grant(
        &grant_at(&f, &peer(&w), &["worker"], 1, start, DAY),
        T0,
        true,
    );
    let take = |index: &mut WarrantsIndex, at: i64| {
        index.judge(&agent(&w), "take", "jobs", None, false, &none(), at)
    };
    assert!(!take(&mut index, start - warrants::MAX_DRIFT_MILLIS - 1).permitted);
    assert!(take(&mut index, start - warrants::MAX_DRIFT_MILLIS).permitted);
    assert!(take(&mut index, start + DAY - 1).permitted);
    let expired = take(&mut index, start + DAY);
    assert_eq!(expired.reason.as_deref(), Some("expired"));
    assert!(
        expired.explain.contains("passed notAfter"),
        "{}",
        expired.explain
    );
}

/// D65 (2026-12-15): a grant ended by writing it again with `notAfter` at the end counts for an
/// act stamped before the end and not for one stamped after it, nor for an act judged as it
/// happens; a revocation, a grant that names no role, counts for no act whenever stamped.
#[test]
fn an_ended_grant_counts_for_acts_before_its_end_and_a_revocation_for_none() {
    let f = founder();
    let w = member("w");
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), T0);
    index.offer_grant(&grant(&f, &peer(&w), &["worker"], 1), T0, true);
    let end = T0 + DAY;
    // GroupWarrants.end: the same roles again, from the longest span before the end until it
    let lifetime = warrants::MAX_GRANT_LIFETIME_MILLIS;
    index.offer_grant(
        &grant_at(&f, &peer(&w), &["worker"], 2, end - lifetime, lifetime),
        T0,
        true,
    );
    let now = end + DAY;
    let take = |index: &mut WarrantsIndex, act: Option<i64>| {
        index.judge_act(&agent(&w), "take", "jobs", None, false, &none(), now, act)
    };
    assert!(
        take(&mut index, Some(end - 1)).permitted,
        "an act stamped before the end"
    );
    let after = take(&mut index, Some(end));
    assert!(!after.permitted, "an act stamped at the end or after it");
    assert_eq!(after.reason.as_deref(), Some("expired"));
    assert!(
        !take(&mut index, None).permitted,
        "an act judged as it happens"
    );
    assert!(
        !index
            .judge(&agent(&w), "take", "jobs", None, false, &none(), now)
            .permitted,
        "judge is judge_act with no act time"
    );
    // a revocation counts for no act, whenever stamped
    index.offer_grant(&grant_at(&f, &peer(&w), &[], 3, end, DAY), now, true);
    assert!(!take(&mut index, Some(end - 1)).permitted);
    assert!(!take(&mut index, Some(end + 1)).permitted);
}

#[test]
fn a_delegation_counts_while_live_and_signed_by_the_founder_or_a_trusted_key() {
    let f = founder();
    let k2 = member("k2");
    let holder = member("holder");
    let invite = member("invite");
    let not_after = NOW + DAY;
    // A delegated credential under a delegation the founder signed.
    let delegation = social::delegate(&f, &group(), invite.public_raw(), not_after, Some("crew"));
    let credential = social::issue_delegated(&delegation, &invite, holder.peer_id()).unwrap();
    let proof = warrants::proven_delegation(&credential, holder.peer_id(), &group(), f.peer_id())
        .expect("the credential proves its delegation");
    assert_eq!(proof.not_after_ms, not_after);
    assert_eq!(proof.signer_key_hex, None, "the founder signed it");
    assert_eq!(proof.hash, social::delegation_hash(&credential).unwrap());
    // Bound to its holder and its group.
    assert!(
        warrants::proven_delegation(
            &credential,
            member("other").peer_id(),
            &group(),
            f.peer_id()
        )
        .is_none()
    );
    assert!(
        warrants::proven_delegation(&credential, holder.peer_id(), "zOther", f.peer_id()).is_none()
    );
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), NOW);
    index.offer_grant(&grant(&f, &proof.subject, &["worker"], 1), NOW, true);
    index.prove_delegations(holder.peer_id(), vec![proof.clone()], NOW);
    let take = |index: &mut WarrantsIndex, at: i64| {
        index.judge(&agent(&holder), "take", "jobs", None, false, &none(), at)
    };
    assert!(take(&mut index, NOW).permitted);
    assert!(take(&mut index, not_after - 1).permitted);
    let lapsed = take(&mut index, not_after);
    assert_eq!(lapsed.reason.as_deref(), Some("expired"));
    assert!(
        lapsed.explain.contains("delegation that proves"),
        "{}",
        lapsed.explain
    );
    // D25: a delegation K2 signed counts only while the book trusts K2.
    let k2_delegation = social::delegate(&k2, &group(), invite.public_raw(), not_after, None);
    let k2_credential = social::issue_delegated(&k2_delegation, &invite, holder.peer_id()).unwrap();
    let k2_proof =
        warrants::proven_delegation(&k2_credential, holder.peer_id(), &group(), f.peer_id())
            .expect("any signer's delegation proves; the book decides");
    let k2_hex: String = k2.public_raw().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(k2_proof.signer_key_hex.as_deref(), Some(k2_hex.as_str()));
    let mut index = self::index();
    index.offer_book(&book(&f, 1, &[], None), NOW);
    index.offer_grant(&grant(&f, &k2_proof.subject, &["worker"], 1), NOW, true);
    index.prove_delegations(holder.peer_id(), vec![k2_proof.clone()], NOW);
    let untrusted = take(&mut index, NOW);
    assert_eq!(untrusted.reason.as_deref(), Some("standing"));
    assert!(
        untrusted.explain.contains("delegationKeys"),
        "{}",
        untrusted.explain
    );
    let before = index.changes();
    index.offer_book(&book(&f, 2, &[], Some(vec![k2_hex.clone()])), NOW);
    assert!(index.changes() > before);
    assert!(take(&mut index, NOW).permitted);
    // A book that drops the key ends its delegations at once.
    index.offer_book(&book(&f, 3, &[], None), NOW);
    assert!(!take(&mut index, NOW).permitted);
    // A steward keeps the delegation keys of the book it supersedes.
    let st = member("steward");
    let mut index = self::index();
    index.offer_book(&book(&f, 1, &[], Some(vec![k2_hex.clone()])), NOW);
    index.offer_grant(&grant(&f, &peer(&st), &["steward"], 1), NOW, true);
    index.offer_book(&book(&st, 2, &[], None), NOW);
    assert_eq!(
        index.book_version(NOW),
        1,
        "a steward's book that drops a key does not count"
    );
    index.offer_book(&book(&st, 3, &[], Some(vec![k2_hex])), NOW);
    assert_eq!(index.book_version(NOW), 3);
}

#[test]
fn records_written_into_warrants_are_judged_by_their_signers_standing() {
    let f = founder();
    let st = member("steward");
    let w = member("w");
    let mut index = index();
    let first = book(&f, 1, &[], None);
    let verdict = index.judge_record(
        Some(&WarrantsRecord::Book(first.clone())),
        &f.agent("rust"),
        NOW,
    );
    assert!(verdict.counts, "{}", verdict.explain);
    index.offer_book(&first, NOW);
    // Written by a peer other than its signer: a forgery, which strikes.
    let forged = index.judge_record(
        Some(&WarrantsRecord::Book(first.clone())),
        &w.agent("rust"),
        NOW,
    );
    assert!(!forged.counts && forged.strikes);
    assert_eq!(forged.reason.as_deref(), Some("forged"));
    assert!(index.judge_record(None, &w.agent("rust"), NOW).strikes);
    // A signer with no standing (yet): late evidence, no strike.
    let early = grant(&st, &peer(&w), &["worker"], 1);
    let late = index.judge_record(
        Some(&WarrantsRecord::Grant(early.clone())),
        &st.agent("rust"),
        NOW,
    );
    assert_eq!(late.reason.as_deref(), Some("standing"));
    assert!(!late.strikes);
    index.offer_grant(&grant(&f, &peer(&st), &["steward"], 1), NOW, true);
    assert!(
        index
            .judge_record(Some(&WarrantsRecord::Grant(early)), &st.agent("rust"), NOW)
            .counts
    );
    // A steward's book with a sensitive permission is refused, not struck.
    let stamping = (
        "door".to_owned(),
        CustomRole::new("", vec![p("write chat stamp subject")]).unwrap(),
    );
    let sensitive = book_with(&st, 2, &[], None, vec![stamping]);
    let verdict = index.judge_record(
        Some(&WarrantsRecord::Book(sensitive)),
        &st.agent("rust"),
        NOW,
    );
    assert_eq!(verdict.reason.as_deref(), Some("sensitive"));
    assert!(!verdict.strikes);
    // The reader of an entry's payload.
    assert_eq!(
        WarrantsRecord::read(warrants::BOOK_TYPE, &first.encode()),
        Some(WarrantsRecord::Book(first))
    );
    assert_eq!(WarrantsRecord::read(warrants::GRANT_TYPE, b"junk"), None);
}

#[test]
fn hinted_grants_count_and_a_grant_naming_a_newer_book_says_so() {
    let f = founder();
    let w = member("w");
    let mut index = index();
    index.offer_book(&book(&f, 1, &[], None), NOW);
    let mut late = grant(&f, &peer(&w), &["worker"], 1);
    late.book = 5;
    let late = late.signed(&f);
    let hinted =
        warrants::read_hint(&warrants::hint(std::slice::from_ref(&late)).unwrap()).unwrap();
    assert_eq!(index.offer_hint(&hinted, NOW), 1);
    assert!(!index.held_in_space(&late));
    let refused = index.judge(&agent(&w), "read", "ledger", None, false, &none(), NOW);
    assert_eq!(refused.reason.as_deref(), Some("late-book"));
    let before = index.changes();
    assert_eq!(index.offer_grant(&late, NOW, true), warrants::Offer::Known);
    assert!(index.held_in_space(&late));
    assert!(
        index.changes() > before,
        "a hinted grant read from the space moves the hint"
    );
}

/// D36 (2026-12-10): a permission names a namespaced schema name by a tail after `/`; the judge
/// never fails on a kind, and a refusal names the kind by its last tail.
#[test]
fn a_namespaced_kind_is_named_by_its_tail_and_the_judge_never_fails() {
    let f = founder();
    let m = member("d36-m");
    let x = member("d36-x");
    let finding = "https://example.org/console#Finding";
    let chat = "https://example.org/agentspaces/a2ui/v1/ChatMessage";
    let extra = vec![
        (
            "analyst".to_owned(),
            CustomRole::new(
                "Writes findings",
                vec![p("write ledger/console#Finding own")],
            )
            .unwrap(),
        ),
        (
            "talker".to_owned(),
            CustomRole::new(
                "Writes lines",
                vec![
                    p("write ledger/ChatMessage"),
                    p(&format!("take ledger/{chat} any")),
                ],
            )
            .unwrap(),
        ),
        (
            "old".to_owned(),
            CustomRole::new("Before D36", vec![p("write ledger/ChatMessage#v1")]).unwrap(),
        ),
    ];
    let mut index = index();
    index.offer_book(&book_with(&f, 1, &[], None, extra), NOW);
    index.offer_grant(&grant(&f, &peer(&m), &["analyst", "talker"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&x), &["old"], 1), NOW, true);
    let mut judge = |who: &Identity, verb: &str, kind: &str, own: bool| {
        index.judge(&agent(who), verb, "ledger", Some(kind), own, &none(), NOW)
    };
    assert!(judge(&m, "write", finding, true).permitted);
    assert!(judge(&m, "write", chat, true).permitted);
    assert!(
        judge(&m, "take", chat, false).permitted,
        "the full name covers itself"
    );
    let old = judge(&x, "write", chat, true);
    assert!(!old.permitted);
    assert_eq!(old.reason.as_deref(), Some("kind"));
    assert!(
        old.explain
            .starts_with("write ledger/ChatMessage own needs role officer or talker"),
        "{}",
        old.explain
    );
    let none_held = judge(&x, "write", finding, true);
    assert!(!none_held.permitted);
    assert!(
        none_held
            .explain
            .starts_with("write ledger/console#Finding own needs role analyst or officer"),
        "{}",
        none_held.explain
    );
    assert!(
        judge(&x, "write", "a.b,c", true)
            .explain
            .starts_with("write ledger own needs"),
    );
    assert!(
        judge(&x, "write", "https://example.org/app/", true)
            .explain
            .starts_with("write ledger/https://example.org/app/ own needs"),
    );
    assert_eq!(
        p(&format!("write findings/{finding}")).kind(),
        Some(finding)
    );
}

// ------------------------------------------------------------------- read secrecy (D29)

/// The book with the read-secrecy roles: `orders` writes ledger orders and reads nothing,
/// `taker` takes from the ledger, `kind-reader` reads one kind of it.
fn secrecy_book(f: &Identity) -> RoleBook {
    let extra = vec![
        (
            "orders".to_owned(),
            CustomRole::new("Drops orders", vec![p("write ledger/Order#v1 own")]).unwrap(),
        ),
        (
            "taker".to_owned(),
            CustomRole::new("Takes from the ledger", vec![p("take ledger any")]).unwrap(),
        ),
        (
            "kind-reader".to_owned(),
            CustomRole::new("Reads orders", vec![p("read ledger/Order#v1")]).unwrap(),
        ),
    ];
    book_with(f, 1, &[], None, extra)
}

#[test]
fn a_closed_space_is_read_by_its_readers_and_written_by_its_writers_alone() {
    let f = founder();
    let (r, w, t, k, n, a) = (
        member("r"),
        member("w"),
        member("t"),
        member("k"),
        member("n"),
        member("a"),
    );
    let mut index = index();
    // D27: before the book every space is closed and only the founder reads.
    assert!(index.peer_reads(f.peer_id(), "jobs", NOW));
    assert!(!index.peer_reads(r.peer_id(), "jobs", NOW));
    assert!(
        index.peer_reads(r.peer_id(), warrants::SPACE, NOW),
        "every member reads warrants"
    );
    assert!(!index.peer_writes(r.peer_id(), warrants::SPACE, NOW));
    index.offer_book(&secrecy_book(&f), NOW);
    index.offer_grant(&grant(&f, &peer(&r), &["reporter"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&w), &["orders"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&t), &["taker"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&k), &["kind-reader"], 1), NOW, true);
    // An agent's grant makes its peer a reader (D29a).
    index.offer_grant(
        &grant(
            &f,
            &warrants::agent_subject(&a.agent("analyst")),
            &["reporter"],
            1,
        ),
        NOW,
        true,
    );
    for (who, reads, writes) in [
        (&f, true, true),
        (&r, true, false),
        (&w, false, true),
        (&t, true, false),
        (&k, false, false),
        (&n, false, false),
        (&a, true, false),
    ] {
        assert_eq!(
            index.peer_reads(who.peer_id(), "ledger", NOW),
            reads,
            "{}",
            who.peer_id()
        );
        assert_eq!(
            index.peer_writes(who.peer_id(), "ledger", NOW),
            writes,
            "{}",
            who.peer_id()
        );
    }
    // A space that is not closed is read by every member.
    assert!(index.peer_reads(n.peer_id(), "jobs", NOW));
    assert!(index.peer_reads(n.peer_id(), "bazaar", NOW));
}

#[test]
fn the_serving_of_a_pair_is_judged_by_one_book_for_both_peers() {
    let f = founder();
    let (r, w, n) = (member("r"), member("w"), member("n"));
    let mut index = index();
    index.offer_book(&secrecy_book(&f), NOW);
    index.offer_grant(&grant(&f, &peer(&r), &["reporter"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&w), &["orders"], 1), NOW, true);
    use warrants::Serving;
    let serving = |index: &mut WarrantsIndex, a: &Identity, b: &Identity, space: &str| {
        warrants::serving(index, a.peer_id(), b.peer_id(), space, NOW)
    };
    assert_eq!(serving(&mut index, &f, &r, "ledger"), Serving::Full);
    assert_eq!(serving(&mut index, &f, &w, "ledger"), Serving::Collect);
    assert_eq!(serving(&mut index, &w, &f, "ledger"), Serving::Deliver);
    assert_eq!(serving(&mut index, &f, &n, "ledger"), Serving::None);
    assert_eq!(
        serving(&mut index, &n, &f, "ledger"),
        Serving::None,
        "both ways"
    );
    assert_eq!(serving(&mut index, &w, &n, "ledger"), Serving::None);
    assert_eq!(serving(&mut index, &n, &w, "ledger"), Serving::None);
    assert_eq!(serving(&mut index, &f, &n, "jobs"), Serving::Full);
    assert_eq!(serving(&mut index, &f, &n, warrants::SPACE), Serving::Full);
    assert!(Serving::Deliver.pushes() && Serving::Deliver.answers());
    assert!(!Serving::Collect.pushes() && !Serving::Collect.answers());
    assert!(warrants::drop_box(&mut index, w.peer_id(), "ledger", NOW));
    assert!(!warrants::drop_box(&mut index, r.peer_id(), "ledger", NOW));
    assert!(!warrants::drop_box(&mut index, w.peer_id(), "jobs", NOW));
    // A stream relayed without a replica goes to the space's readers alone (D29c).
    assert_eq!(
        warrants::gate_serving(&mut index, n.peer_id(), "ledger", NOW),
        Serving::None
    );
    assert_eq!(
        warrants::gate_serving(&mut index, r.peer_id(), "ledger", NOW),
        Serving::Full
    );
    assert_eq!(warrants::space_of_stream("space:ledger"), Some("ledger"));
    assert_eq!(warrants::space_of_stream("pdt:ledger:main"), Some("ledger"));
    assert_eq!(warrants::space_of_stream("peers"), None);
    assert_eq!(warrants::WITHHELD_KINDS.len(), 10);
}

#[test]
fn attach_needs_read_or_write_once_the_book_counts_and_reads_are_judged_per_agent() {
    let f = founder();
    let (r, n, t) = (member("r"), member("n"), member("t"));
    let mut index = index();
    // Before the book the attach waits: the space opens and is served nothing.
    assert_eq!(
        warrants::refuses_attach(&mut index, n.peer_id(), "ledger", NOW),
        None
    );
    index.offer_book(&secrecy_book(&f), NOW);
    index.offer_grant(&grant(&f, &peer(&r), &["reporter"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&t), &["taker"], 1), NOW, true);
    index.offer_grant(
        &grant(
            &f,
            &warrants::agent_subject(&n.agent("orders")),
            &["kind-reader"],
            1,
        ),
        NOW,
        true,
    );
    // A read of one kind serves no stream, so it attaches nothing either.
    let refused = warrants::refuses_attach(&mut index, n.peer_id(), "ledger", NOW)
        .expect("a peer without read or write attaches no closed space");
    assert!(
        refused.contains("cannot attach the closed space 'ledger'"),
        "{refused}"
    );
    assert!(refused.contains("AZ-E-04"), "{refused}");
    let counted = index
        .refusals()
        .counts()
        .get(&("ledger".to_owned(), "read".to_owned(), "no-read".to_owned()))
        .copied();
    assert_eq!(counted, Some(1));
    assert_eq!(
        warrants::refuses_attach(&mut index, r.peer_id(), "ledger", NOW),
        None
    );
    assert_eq!(
        warrants::refuses_attach(&mut index, n.peer_id(), "jobs", NOW),
        None
    );
    // D29h: an agent with read ledger reads every entry.
    assert!(warrants::reads_all(
        &mut index,
        &r.agent("x"),
        "ledger",
        NOW
    ));
    // A read of one kind reads that kind only; it serves no stream to its peer.
    let orders = n.agent("orders");
    assert!(!warrants::reads_all(&mut index, &orders, "ledger", NOW));
    assert!(warrants::reads_any(&mut index, &orders, "ledger", NOW));
    assert!(warrants::admits_read(
        &mut index,
        &orders,
        "ledger",
        Some("com.acme.Order#v1"),
        false,
        NOW
    ));
    assert!(!warrants::admits_read(
        &mut index,
        &orders,
        "ledger",
        Some("com.acme.Line#v1"),
        false,
        NOW
    ));
    assert!(!index.peer_reads(n.peer_id(), "ledger", NOW));
    // D29g per agent: a taker reads what it may take.
    let taker = t.agent("x");
    assert!(!warrants::reads_all(&mut index, &taker, "ledger", NOW));
    assert!(warrants::admits_read(
        &mut index,
        &taker,
        "ledger",
        Some("com.acme.Line#v1"),
        false,
        NOW
    ));
    // With neither, the read is refused and counted with verb read.
    let other = n.agent("helper");
    let before = index.refusals().total();
    assert!(!warrants::reads_any(&mut index, &other, "ledger", NOW));
    assert_eq!(index.refusals().total(), before + 1);
    assert!(
        warrants::explain_read(&mut index, &other, "ledger", NOW)
            .starts_with("read ledger any needs")
    );
    // Spaces that are not closed, and warrants, read as before.
    assert!(warrants::reads_all(&mut index, &other, "jobs", NOW));
    assert!(warrants::reads_all(
        &mut index,
        &other,
        warrants::SPACE,
        NOW
    ));
}

/// D46 (outrank to replace, authorization audit AZ6-01): a steward's newer grant for the officer's
/// subject, or for a subject the founder granted, never counts and is refused as `outranked`,
/// without a strike; the officer keeps `officer` and its standing.
#[test]
fn a_steward_cannot_demote_an_officer_d46() {
    let f = founder();
    let (o, st, m) = (member("officer"), member("steward"), member("m"));
    let mut index = index();
    index.offer_book(&book(&f, 1, &[&o], None), NOW);
    index.offer_grant(&grant(&f, &peer(&o), &["officer"], 1), NOW, true);
    index.offer_grant(&grant(&o, &peer(&st), &["steward"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&m), &["worker"], 1), NOW, true);
    for g in [
        grant(&st, &peer(&o), &["member"], 1 << 40),
        grant(&st, &peer(&m), &[], 2),
    ] {
        let verdict = index.judge_record(
            Some(&WarrantsRecord::Grant(g.clone())),
            &st.agent("rust"),
            NOW,
        );
        assert!(!verdict.counts);
        assert_eq!(verdict.reason.as_deref(), Some("outranked"));
        assert!(!verdict.strikes);
        index.offer_grant(&g, NOW, true);
    }
    assert!(
        index.is_officer(&agent(&o), NOW),
        "PREVENTED: the officer keeps officer"
    );
    assert_eq!(index.standing(o.peer_id(), NOW), Standing::Officer);
    assert_eq!(index.grant(&peer(&m), NOW).unwrap().roles, ["worker"]);
    // an officer replaces a steward's grant
    let x = member("x");
    index.offer_grant(&grant(&st, &peer(&x), &["worker"], 1), NOW, true);
    index.offer_grant(&grant(&o, &peer(&x), &[], 2), NOW, true);
    assert!(index.grant(&peer(&x), NOW).unwrap().roles.is_empty());
}

/// SPEC §7.5a draft *Person subjects* (2026-12-20; Java
/// `WarrantsIndexTest.aPersonGrantIsLookedUpOnlyAndNeverGivesAnAgentARight`): a `person:` grant is
/// looked up by `person_roles`, live, counted, roles the book defines with no permission; it
/// counts against the subject cap; D46 and D65 hold for it; and no agent, peer or delegation is
/// judged under it: no write, take or read, no standing, no officer. `held_until` is the latest
/// `notAfter` held for a subject, from any signer, counted or not.
#[test]
fn a_person_grant_is_looked_up_only_and_never_gives_an_agent_a_right() {
    let f = founder();
    let (o, st, m, w) = (
        member("officer"),
        member("steward"),
        member("m"),
        member("w"),
    );
    let extra = vec![
        (
            "analyst".to_owned(),
            CustomRole::new("Acknowledges alerts in the watch app", Vec::new()).unwrap(),
        ),
        (
            "auditor".to_owned(),
            CustomRole::new("Reads the watch app's history", Vec::new()).unwrap(),
        ),
    ];
    let mut index = index();
    index.offer_book(&book_with(&f, 1, &[&o], None, extra), NOW);
    index.offer_grant(&grant(&f, &peer(&o), &["officer"], 1), NOW, true);
    index.offer_grant(&grant(&f, &peer(&st), &["steward"], 1), NOW, true);
    let ana = warrants::person_subject("https://login.example.org", "ana").unwrap();
    let bo = warrants::person_subject("https://login.example.org", "bo").unwrap();
    let sorted = |set: std::collections::BTreeSet<String>| set.into_iter().collect::<Vec<_>>();
    assert!(
        index.person_roles(&ana, NOW).unwrap().is_empty(),
        "no grant"
    );
    assert_eq!(index.held_until(&ana), None);
    let book = index.book(NOW).cloned();
    assert!(warrants::person_role("analyst", book.as_ref()));
    assert!(
        !warrants::person_role("worker", book.as_ref()),
        "a role with permissions"
    );
    assert!(
        !warrants::person_role("officer", book.as_ref()),
        "a built-in role"
    );
    assert!(!warrants::person_role("analyst", None), "no book");

    // live: the custom roles without permissions; a role that carries permissions is never a
    // person's
    let subjects = index.subject_count();
    index.offer_grant(
        &grant(&f, &ana, &["analyst", "auditor", "worker"], 1),
        NOW,
        true,
    );
    assert_eq!(
        index.subject_count(),
        subjects + 1,
        "people count against the subject cap"
    );
    assert_eq!(
        sorted(index.person_roles(&ana, NOW).unwrap()),
        ["analyst", "auditor"]
    );
    assert_eq!(
        sorted(index.person_roles(&ana, T0 + 7 * DAY - 1).unwrap()),
        ["analyst", "auditor"]
    );
    assert!(
        index.person_roles(&ana, T0 + 7 * DAY).unwrap().is_empty(),
        "expired at notAfter"
    );
    assert!(
        index
            .person_roles(&peer(&m), NOW)
            .unwrap_err()
            .contains("person:")
    );

    // never a right for anyone: no agent, peer or delegation is judged under a person subject
    for who in [&m, &w, &st] {
        assert!(
            !index
                .subjects_of(&agent(who), NOW)
                .iter()
                .any(|s| warrants::is_person_subject(s))
        );
        let roles = index.roles(&agent(who), NOW);
        for role in ["analyst", "auditor", "worker"] {
            assert!(!roles.contains(role), "{role}");
        }
        assert!(!index.peer_reads(who.peer_id(), "ledger", NOW));
        assert!(!index.peer_writes(who.peer_id(), "ledger", NOW));
        for (verb, space, own) in [
            ("write", "ledger", true),
            ("read", "ledger", false),
            ("take", "jobs", false),
        ] {
            assert!(
                !index
                    .judge(&agent(who), verb, space, None, own, &none(), NOW)
                    .permitted,
                "{verb} {space}"
            );
        }
    }
    assert!(
        !index
            .officers(NOW)
            .iter()
            .any(|s| warrants::is_person_subject(s))
    );
    assert_eq!(
        index.signers(NOW).len(),
        3,
        "the founder, the officer, the steward: a person never signs"
    );

    // D46: a steward cannot revoke the founder's person grant; the founder can
    let lifetime = warrants::MAX_GRANT_LIFETIME_MILLIS;
    index.offer_grant(
        &grant_at(&st, &ana, &[], 2, T0 + 2_000, lifetime),
        NOW,
        true,
    );
    assert_eq!(
        sorted(index.person_roles(&ana, NOW).unwrap()),
        ["analyst", "auditor"],
        "outranked"
    );
    index.offer_grant(&grant_at(&f, &ana, &[], 3, T0 + 3_000, 7 * DAY), NOW, true);
    assert!(index.person_roles(&ana, NOW).unwrap().is_empty(), "revoked");
    assert_eq!(
        index.held_until(&ana),
        Some(Instant::from_millis(T0 + 2_000 + lifetime)),
        "the latest notAfter held, the outranked steward's included"
    );

    // D65: an ended grant counts for no lookup from its end on
    index.offer_grant(&grant(&o, &bo, &["analyst"], 1), NOW, true);
    assert_eq!(sorted(index.person_roles(&bo, NOW).unwrap()), ["analyst"]);
    let end = NOW + 1_000;
    index.offer_grant(
        &grant_at(&o, &bo, &["analyst"], 2, end - lifetime, lifetime),
        NOW,
        true,
    );
    assert_eq!(
        sorted(index.person_roles(&bo, NOW).unwrap()),
        ["analyst"],
        "before its end"
    );
    assert!(
        index.person_roles(&bo, end).unwrap().is_empty(),
        "ended (D65)"
    );
}
