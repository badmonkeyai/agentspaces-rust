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

//! The warrants vectors of SPEC annex I.10 (`warrants_*`), read as Java's `WarrantsVectorsTest`
//! reads them: every permission text parses to its canonical text and CBOR, every malformed text
//! is refused at its position, every record decodes strictly, re-encodes to its bytes, verifies,
//! and gets the verdict `warrants_cases` names, and the `aspace:roles` hint carries the worker
//! grant. Ed25519 is deterministic, so re-signing the founder's records reproduces their bytes.

use crate::common;

use agentspaces_wire::cbor::{self, Value};
use agentspaces_wire::crypto;
use agentspaces_wire::identity::Identity;
use agentspaces_wire::warrants::{
    self, Permission, Posture, RoleBook, RoleGrant, Standing, book_refusal, grant_refusal,
};
use common::{golden, hex, s};

/// Every warrants vector of `golden.json`, spelled out (the coverage gate reads these names).
const VECTORS: [&str; 20] = [
    "warrants_permission_cases",
    "warrants_permission_malformed",
    "warrants_role_book_cbor",
    "warrants_role_book_officers_at_cap_cbor",
    "warrants_role_book_officers_over_cap_cbor",
    "warrants_role_book_builtin_role_cbor",
    "warrants_role_book_sensitive_by_steward_cbor",
    "warrants_role_book_delegation_keys_cbor",
    "warrants_role_grant_cbor",
    "warrants_role_grant_officer_cbor",
    "warrants_role_grant_steward_cbor",
    "warrants_role_grant_steward_by_steward_cbor",
    "warrants_role_grant_officer_by_steward_cbor",
    "warrants_role_grant_steward_self_cbor",
    "warrants_role_grant_expired_cbor",
    "warrants_role_grant_officer_delegation_cbor",
    "warrants_role_grant_revoke_cbor",
    "warrants_role_grant_person_cbor",
    "warrants_roles_hint",
    "warrants_cases",
];

fn founder() -> Identity {
    Identity::from_pkcs8(&hex("private_key_pkcs8")).expect("the golden identity")
}

/// A golden member's identity: the seed is SHA-256 of `aspace-warrants-golden-<name>`.
fn golden_member(name: &str) -> Identity {
    let seed = crypto::port().sha256(format!("aspace-warrants-golden-{name}").as_bytes());
    Identity::from_seed(&seed)
}

#[test]
fn the_vector_list_is_every_warrants_vector() {
    let mut held: Vec<&str> = golden()
        .as_object()
        .expect("golden.json is an object")
        .keys()
        .filter(|key| key.starts_with("warrants_"))
        .map(String::as_str)
        .collect();
    held.sort_unstable();
    let mut named = VECTORS.to_vec();
    named.sort_unstable();
    assert_eq!(held, named);
}

#[test]
fn every_permission_text_parses_to_its_canonical_text_and_cbor() {
    let cases = golden()["warrants_permission_cases"]
        .as_array()
        .expect("cases");
    assert_eq!(cases.len(), 12);
    for case in cases {
        let text = case["text"].as_str().expect("text");
        let p = Permission::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(p.text(), case["canonical"].as_str().unwrap(), "{text}");
        let wire = ::hex::decode(case["cbor"].as_str().unwrap()).unwrap();
        assert_eq!(cbor::encode(&p.to_value()), wire, "{text}");
        let read = Permission::from_value(&cbor::decode(&wire).unwrap()).expect("reads");
        assert_eq!(read, p, "{text}");
        assert_eq!(Permission::parse(&p.text()).unwrap(), p, "{text}");
    }
}

/// D46 (2026-12-10, outrank to replace): a newer grant replaces the counted one only when its
/// signer stands at least as high and may grant every role either grant names.
#[test]
fn every_replace_case_replaces_or_is_outranked_as_it_says() {
    let mut cases = 0;
    let mut verdicts = std::collections::BTreeSet::new();
    let roles = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .expect("roles")
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect()
    };
    for case in golden()["warrants_cases"].as_array().expect("cases") {
        if case["record"] != "replace" {
            continue;
        }
        cases += 1;
        let older = Standing::parse(case["olderSigner"].as_str().unwrap()).expect("a standing");
        let newer = Standing::parse(case["newerSigner"].as_str().unwrap()).expect("a standing");
        let got = if warrants::replace_refusal(
            older,
            &roles(&case["olderRoles"]),
            newer,
            &roles(&case["newerRoles"]),
        )
        .is_none()
        {
            "replaces"
        } else {
            "outranked"
        };
        assert_eq!(
            got,
            case["verdict"].as_str().unwrap(),
            "{}",
            case["why"].as_str().unwrap_or_default()
        );
        verdicts.insert(got);
    }
    assert_eq!(cases, 10);
    assert_eq!(verdicts.len(), 2);
}

/// D65 (2026-12-15): whether a counted grant counts for an act, judged at the act's own time
/// (`warrants::counts_for`, Java `WarrantRules.countsFor`): an ended grant that names roles for an
/// act stamped while it was live, a revocation for no act, a live grant for any act, and an act
/// with no stamp of its own on the judge's clock alone.
#[test]
fn every_act_case_counts_the_grant_by_the_acts_own_time() {
    let millis = |v: &serde_json::Value| {
        agentspaces_wire::time::parse_instant_millis(v.as_str().expect("an instant"))
            .expect("a canonical instant")
    };
    let mut cases = 0;
    let mut verdicts = std::collections::BTreeSet::new();
    for case in golden()["warrants_cases"].as_array().expect("cases") {
        if case["record"] != "act" {
            continue;
        }
        cases += 1;
        let name = case["vector"].as_str().expect("vector");
        assert!(VECTORS.contains(&name), "{name} is a warrants vector");
        let grant = RoleGrant::read(&hex(name)).expect("a grant");
        let act = case.get("act").filter(|act| !act.is_null()).map(millis);
        let got = if warrants::counts_for(&grant, millis(&case["now"]), act) {
            "counts"
        } else {
            "not-counted"
        };
        assert_eq!(
            got,
            case["verdict"].as_str().unwrap(),
            "{name}: {}",
            case["why"].as_str().unwrap_or_default()
        );
        verdicts.insert(got);
    }
    assert_eq!(cases, 5);
    assert_eq!(
        verdicts.len(),
        2,
        "counts and not-counted are both exercised"
    );
}

/// D36 (2026-12-10): a kind covers a schema name it equals or whose tail after `.`, `$` or `/` it
/// names; a refusal names the schema name by its last tail, else its full name, else no kind.
#[test]
fn every_kind_case_covers_and_names_as_it_says() {
    let mut kinds = 0;
    let mut verdicts = Vec::new();
    for case in golden()["warrants_cases"].as_array().expect("cases") {
        if case["record"] != "kind" {
            continue;
        }
        kinds += 1;
        let text = case["permission"].as_str().expect("permission");
        let name = case["schemaName"].as_str().expect("schemaName");
        let p = Permission::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        let got = if warrants::covers_kind(&p, Some(name)) {
            "covered"
        } else {
            "not-covered"
        };
        assert_eq!(
            got,
            case["verdict"].as_str().unwrap(),
            "{text} on {name}: {}",
            case["why"].as_str().unwrap_or_default()
        );
        verdicts.push(got);
        assert_eq!(
            warrants::naming_kind(Some(name)),
            case["names"].as_str(),
            "the kind a refusal names {name} by"
        );
    }
    assert_eq!(kinds, 12);
    assert!(verdicts.contains(&"covered") && verdicts.contains(&"not-covered"));
}

#[test]
fn every_malformed_text_is_refused_at_its_position() {
    for case in golden()["warrants_permission_malformed"]
        .as_array()
        .expect("cases")
    {
        let text = case["text"].as_str().expect("text");
        let error = Permission::parse(text).expect_err(text);
        assert_eq!(
            error.position,
            usize::try_from(case["position"].as_u64().unwrap()).unwrap(),
            "{text:?}"
        );
        assert_eq!(
            error.expected,
            case["expected"].as_str().unwrap(),
            "{text:?}"
        );
    }
}

#[test]
fn every_record_vector_reads_as_its_case_says() {
    let founders = RoleBook::read(&hex("warrants_role_book_cbor")).expect("the founder's book");
    let mut verdicts = Vec::new();
    for case in golden()["warrants_cases"].as_array().expect("cases") {
        if case["record"] == "kind" || case["record"] == "replace" || case["record"] == "act" {
            continue; // D36, D46 and D65 cases have their own tests
        }
        let name = case["vector"].as_str().expect("vector");
        assert!(VECTORS.contains(&name), "{name} is a warrants vector");
        let wire = hex(name);
        let standing = Standing::parse(case["signer"].as_str().unwrap()).expect("a standing");
        let got = if case["record"] == "book" {
            match RoleBook::read(&wire) {
                Err(_) => "undecodable",
                Ok(book) => {
                    assert_eq!(book.encode(), wire, "{name} re-encodes");
                    assert!(book.verifies(), "{name} verifies");
                    match book_refusal(&book, standing, Some(&founders.officers)) {
                        Some(_) => "refused",
                        None => "valid",
                    }
                }
            }
        } else {
            match RoleGrant::read(&wire) {
                Err(_) => "undecodable",
                Ok(grant) => {
                    assert_eq!(grant.encode(), wire, "{name} re-encodes");
                    assert!(grant.verifies(), "{name} verifies");
                    let now =
                        agentspaces_wire::time::parse_instant_millis(case["now"].as_str().unwrap())
                            .unwrap();
                    if grant_refusal(&grant, standing).is_some() {
                        "refused"
                    } else if grant.live_at(now) {
                        "valid"
                    } else {
                        "expired"
                    }
                }
            }
        };
        assert_eq!(
            got,
            case["verdict"].as_str().unwrap(),
            "{name}: {}",
            case["why"].as_str().unwrap_or_default()
        );
        verdicts.push(got);
    }
    for verdict in ["valid", "refused", "undecodable", "expired"] {
        assert!(verdicts.contains(&verdict), "{verdict} is exercised");
    }
    assert_eq!(founders.officers.len(), 1);
    assert_eq!(founders.posture_of("ledger"), Posture::Closed);
    assert_eq!(founders.posture_of("jobs"), Posture::Guarded);
    assert_eq!(founders.posture_of("elsewhere"), Posture::Guarded);
    assert_eq!(founders.attested_of("chat"), ["subject".to_owned()]);
    assert_eq!(founders.delegation_keys, None, "no field without keys");
    assert_eq!(
        RoleBook::read(&hex("warrants_role_book_officers_at_cap_cbor"))
            .unwrap()
            .officers
            .len(),
        warrants::MAX_OFFICERS
    );
    let trusting = RoleBook::read(&hex("warrants_role_book_delegation_keys_cbor")).unwrap();
    let keys = trusting.delegation_keys.clone().expect("keys");
    assert_eq!(keys.len(), 1);
    assert!(trusting.trusts_delegation_key(&keys[0]));
    let member_key: String = golden_member("member")
        .public_raw()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(keys[0], member_key, "the third member's key");
    let revoke = RoleGrant::read(&hex("warrants_role_grant_revoke_cbor")).unwrap();
    let worker = RoleGrant::read(&hex("warrants_role_grant_cbor")).unwrap();
    assert!(revoke.revokes());
    assert_eq!(revoke.subject, worker.subject);
    assert!(RoleGrant::newest_order(&revoke, &worker).is_gt());
}

#[test]
fn the_records_name_the_golden_signers_and_re_sign_byte_for_byte() {
    let founder = founder();
    let book = RoleBook::read(&hex("warrants_role_book_cbor")).unwrap();
    assert_eq!(book.group, s("founding_group_id"));
    assert_eq!(book.issuer, founder.peer_id());
    assert_eq!(
        book.officers,
        [warrants::peer_subject(golden_member("officer").peer_id())]
    );
    let resigned = book.clone().signed(&founder);
    assert_eq!(resigned.encode(), hex("warrants_role_book_cbor"));
    let grant = RoleGrant::read(&hex("warrants_role_grant_cbor")).unwrap();
    assert_eq!(
        grant.clone().signed(&founder).encode(),
        hex("warrants_role_grant_cbor")
    );
    let steward = RoleGrant::read(&hex("warrants_role_grant_steward_cbor")).unwrap();
    assert_eq!(steward.issuer, golden_member("officer").peer_id());
    assert_eq!(
        steward.subject,
        warrants::peer_subject(golden_member("steward").peer_id())
    );
    // Any changed byte breaks the signature, and a record without one counts as unsigned.
    let mut forged = grant.clone();
    forged.roles = vec!["reporter".to_owned()];
    assert!(!forged.verifies());
    let mut unsigned = grant;
    unsigned.sig = None;
    assert!(!unsigned.verifies());
}

#[test]
fn the_roles_hint_carries_the_worker_grant() {
    let value = s("warrants_roles_hint");
    let grants = warrants::read_hint(value).expect("the hint reads");
    let worker = RoleGrant::read(&hex("warrants_role_grant_cbor")).unwrap();
    assert_eq!(grants, std::slice::from_ref(&worker));
    assert_eq!(warrants::hint(&grants).unwrap(), value);
    // Padding, a fifth grant, and an unsigned grant are refused.
    assert!(warrants::read_hint(&format!("{value}=")).is_err());
    assert!(warrants::hint(&vec![worker.clone(); 5]).is_err());
    let mut unsigned = worker.clone();
    unsigned.sig = None;
    assert!(warrants::hint(&[unsigned]).is_err());
    let five = cbor::encode(&Value::Array(vec![worker.to_value(); 5]));
    assert!(warrants::read_hint(&warrants::base64url_encode(&five)).is_err());
    // Four distinct grants fit the 2 KiB bound with ordinary subjects.
    assert_eq!(warrants::fit_hint(&vec![worker; 4]).len(), 4);
}

#[test]
fn a_strict_reader_refuses_what_java_refuses() {
    let wire = hex("warrants_role_grant_cbor");
    let value = cbor::decode(&wire).unwrap();
    let map = value.as_map().unwrap();
    // An unknown field, a field out of order, a null, and a missing field.
    let mut extra = map.clone();
    extra.insert("extra", 1);
    assert!(RoleGrant::read(&cbor::encode(&Value::Map(extra))).is_err());
    let mut reordered = agentspaces_wire::cbor::Map::new();
    for (key, item) in map.iter().rev() {
        reordered.insert(key.clone(), item.clone());
    }
    assert!(RoleGrant::read(&cbor::encode(&Value::Map(reordered))).is_err());
    let mut null = map.clone();
    null.insert("sig", Value::Null);
    assert!(RoleGrant::read(&cbor::encode(&Value::Map(null))).is_err());
    let mut missing = map.clone();
    missing.remove("book");
    assert!(RoleGrant::read(&cbor::encode(&Value::Map(missing))).is_err());
    // A permission that carries the reserved `cond` makes its book undecodable.
    let mut cond = Permission::parse("read ledger").unwrap().to_value();
    cond.as_map_mut()
        .unwrap()
        .insert("cond", agentspaces_wire::cbor::Map::new());
    assert!(Permission::from_value(&cond).is_err());
    // A stamp out of canonical order is refused on the wire though the text form sorts it.
    let mut stamp = Permission::parse("write chat stamp issuer,subject")
        .unwrap()
        .to_value();
    stamp.as_map_mut().unwrap().insert(
        "stamp",
        Value::Array(vec![Value::from("subject"), Value::from("issuer")]),
    );
    assert!(Permission::from_value(&stamp).is_err());
    // A book over 32 KiB is refused before it is decoded.
    assert!(RoleBook::read(&vec![0u8; warrants::MAX_BOOK_BYTES + 1]).is_err());
}

/// SPEC §7.5a draft *Person subjects* (2026-12-20): the founder's grant of `analyst` to
/// the person `ana` at `https://idp.example.org` decodes, verifies, re-encodes and re-signs byte
/// for byte, and its subject is the digest [`warrants::person_subject`] gives. A person grant
/// never rides the `aspace:roles` hint, and a person never names a built-in role.
#[test]
fn the_person_grant_vector_decodes_verifies_and_re_encodes_byte_for_byte() {
    let wire = hex("warrants_role_grant_person_cbor");
    let grant = RoleGrant::read(&wire).expect("the person grant decodes");
    assert_eq!(grant.encode(), wire);
    assert!(grant.verifies());
    assert_eq!(grant.clone().signed(&founder()).encode(), wire);
    assert_eq!(
        grant.subject,
        warrants::person_subject("https://idp.example.org", "ana").unwrap()
    );
    assert!(warrants::is_person_subject(&grant.subject));
    assert_eq!(grant.roles, ["analyst".to_owned()]);
    assert!(grant_refusal(&grant, Standing::Founder).is_none());
    assert!(warrants::hint(std::slice::from_ref(&grant)).is_err());
    let smuggled = warrants::base64url_encode(&cbor::encode(&Value::Array(vec![grant.to_value()])));
    assert!(warrants::read_hint(&smuggled).is_err());
    let mut officer = cbor::decode(&wire).unwrap();
    officer
        .as_map_mut()
        .unwrap()
        .insert("roles", Value::Array(vec![Value::from("officer")]));
    assert!(RoleGrant::from_value(&officer).is_err());
}
