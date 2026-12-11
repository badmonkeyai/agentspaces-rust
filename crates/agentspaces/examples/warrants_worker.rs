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

//! The warrants worker of the cross-language warranted-group test (`WarrantsCrossLanguageTest` in
//! the AgentSpaces repository's `agentspaces-spoilers`; srad/authorization.md AZ-G-07, AZ-J-08): a
//! Rust member of a Java-founded warranted group, joined by GroupID through one seed over plain
//! TCP. It stays until told to exit or its deadline passes.
//!
//! ```text
//! cargo run --example warrants_worker -- <host> <port> <group> <founder> <seed-hex> <mode> <hint|-> [max-seconds]
//! ```
//!
//! `founder` is not used: the founding the seed serves names it. Modes:
//!
//! - `honest`: [`WarrantsConfig`] with the grant hint (`-` for none); it judges its own writes and,
//!   as a replica, every entry it receives.
//! - `spoiler`: advertises `wire.authz=1` as an honest member does but runs no judge of its own, as
//!   a patched peer would: it writes whatever it is told.
//! - `nohint`: joins without warrants, so it does not advertise `wire.authz=1`.
//!
//! One command per line on standard input:
//!
//! - `write <space> <type> <text>`: writes `{text: <text>}`; answers `wrote` with the id, or
//!   `refused` with the local refusal (nothing was sent);
//! - `expect <space> <allowed-id> <space> <forbidden-id>`: waits until this replica holds the
//!   allowed entry and has refused at least one entry in the forbidden one's space, then answers
//!   `expect` with what it holds and its refusal counts;
//! - `writebig <space> <type> <bytes> <prefix>`: writes `{text: <prefix> + "y" * bytes}`, a
//!   payload large enough to travel as a block; answers `wrote` with the id and the `payloadRef`;
//! - `held <space> [<id>,<id>...]`: waits until this replica holds every id named (none: at
//!   once), then answers `held` with the ids of the space it holds, whether or not any agent may
//!   read them, and a fingerprint of each state (read secrecy, SPEC §7.5a, D29);
//! - `read <space> <agent> <type>`: reads every entry of the type as the named agent of this
//!   peer and answers `read` with the count, or the refusal (D29h), and the space's `read`
//!   refusal counts;
//! - `attempt <space> <cid|-> <id>,<id>...|-`: tries to draw the space from the seed as a member
//!   without read would: a text pull, a hashed opening, a fetch by ids and a `BLOCK_WANT`;
//!   answers `attempted` with the kinds sent;
//! - `withheld [<kind>,<kind>...]`: waits until this peer has withheld at least one request of
//!   each kind named (none: at once), then answers `withheld` with its counts by kind and by
//!   stream;
//! - `exit`, or the end of standard input.
//!
//! One JSON line per event on standard output: `ready`, `book`, `wrote`, `refused`, `expect`,
//! `held`, `read`, `attempted`, `withheld`, `error`, `done`.

use std::time::{Duration, Instant};

use agentspaces::group::GroupSpec;
use agentspaces::peer::{DEFAULT_AGENT_NAME, Peer, PeerConfig, PeerError, WarrantsConfig};
use agentspaces::space::Template;
use agentspaces::wire::audit::DigestBody;
use agentspaces::wire::bodies::KIND_DIGEST;
use agentspaces::wire::cbor::{self, Map, Value};
use agentspaces::wire::pdt::sha256;
use agentspaces::wire::identity::Identity;
use agentspaces::wire::seed::Seed;
use agentspaces::wire::warrants;
use serde_json::{Value as Json, json};

const SPACES: [&str; 4] = [warrants::SPACE, "ledger", "results", "chat"];

fn emit(event: &str, fields: Json) {
    let mut line = json!({"event": event, "lang": "rust"});
    if let (Some(line), Json::Object(fields)) = (line.as_object_mut(), fields) {
        line.extend(fields);
    }
    println!("{line}");
}

fn seed_of(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut seed = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        seed[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(seed)
}

/// Whether this replica holds an entry of a space.
async fn holds(peer: &Peer, space: &str, entry_id: &str) -> bool {
    peer.space_states(space).await.iter().any(|state| {
        state
            .get("record")
            .and_then(|record| record.get("entryId"))
            .and_then(Value::as_str)
            == Some(entry_id)
    })
}

/// The entries of a space this replica holds, raw (whatever any agent may read), each with a
/// fingerprint of its state.
async fn held_ids(peer: &Peer, space: &str) -> serde_json::Map<String, Json> {
    peer.space_states(space)
        .await
        .into_iter()
        .filter_map(|state| {
            let id = state
                .get("record")
                .and_then(|record| record.get("entryId"))
                .and_then(Value::as_str)?
                .to_owned();
            let fingerprint = hex::encode(sha256(&cbor::encode(&Value::Map(state))));
            Some((id, json!(fingerprint)))
        })
        .collect()
}

/// Asks the seed for a stream as a member without read would (D29): each kind on its own body.
async fn attempt(peer: &Peer, space: &str, cid: &str, ids: Vec<String>) -> Result<Vec<&'static str>, PeerError> {
    let seed = peer.seed_peer().await.ok_or(PeerError::NotConnected)?;
    let stream = format!("space:{space}");
    let empty = DigestBody {
        digests: None,
        hashes: None,
        want: None,
        tree: None,
        ids: None,
        budget: None,
        sketch: None,
    };
    let pull = DigestBody {
        digests: Some(vec![(stream.clone(), Vec::new())]),
        ..empty.clone()
    };
    peer.send_addressed(KIND_DIGEST, pull.encode(), &seed).await?;
    let opening = DigestBody {
        hashes: Some(vec![(stream.clone(), sha256(b"guess").to_vec())]),
        ..empty.clone()
    };
    peer.send_addressed(KIND_DIGEST, opening.encode(), &seed).await?;
    let mut kinds = vec!["pull", "digest"];
    if !ids.is_empty() {
        let fetch = DigestBody {
            ids: Some(vec![(stream.clone(), ids)]),
            budget: Some(65_536),
            ..empty
        };
        peer.send_addressed(KIND_DIGEST, fetch.encode(), &seed).await?;
        kinds.push("fetch");
    }
    if cid != "-" {
        peer.fetch_block(cid, Some(&seed)).await?;
        kinds.push("payload");
    }
    Ok(kinds)
}

/// Reads every entry of a type as the named agent of this peer (D29h): the count, or the refusal.
async fn read_as(peer: &Peer, space: &str, agent: &str, type_name: &str) -> Json {
    let identity = match peer.agent_identity(agent, "PT24H").await {
        Ok(identity) => identity,
        Err(error) => return json!({"refused": true, "count": 0, "message": error.to_string()}),
    };
    match peer
        .space(space)
        .as_agent(identity)
        .read_all(&Template::new(type_name), 1000)
        .await
    {
        Ok(views) => json!({"refused": false, "count": views.len()}),
        Err(error) => json!({"refused": true, "count": 0, "message": error.to_string()}),
    }
}

/// This replica's refusal counts in one space, as `<space>|<verb>|<reason>`.
async fn refusals_in(peer: &Peer, space: &str) -> serde_json::Map<String, Json> {
    let space = space.to_owned();
    peer.warrants(move |index, _| {
        index
            .refusals()
            .counts()
            .iter()
            .filter(|((s, _, _), _)| *s == space)
            .map(|((s, verb, reason), n)| (format!("{s}|{verb}|{reason}"), json!(n)))
            .collect()
    })
    .await
    .unwrap_or_default()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 7 {
        eprintln!(
            "usage: warrants_worker <host> <port> <group> <founder> <seed-hex> <mode> <hint|-> [max-seconds]"
        );
        std::process::exit(2);
    }
    let (host, group, mode, hint) = (&args[0], &args[2], args[5].as_str(), args[6].as_str());
    let (Ok(port), Some(seed)) = (args[1].parse::<u16>(), seed_of(&args[4])) else {
        eprintln!("warrants_worker: the port or the seed does not read");
        std::process::exit(2);
    };
    let max_seconds: f64 = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(120.0);
    let identity = Identity::from_seed(&seed);
    let agent = identity.agent(DEFAULT_AGENT_NAME);
    let mut config = PeerConfig::new(identity.clone(), GroupSpec::Join(group.clone()));
    config.seeds = vec![Seed::new(host, port, "tcp")];
    config.dialers = vec![std::sync::Arc::new(agentspaces::transport::tcp::TcpDialer)];
    match mode {
        "honest" => {
            let mut warranted = WarrantsConfig::new();
            if hint != "-" {
                warranted = match warranted.with_grant_hint(hint) {
                    Ok(warranted) => warranted,
                    Err(error) => {
                        eprintln!("warrants_worker: {error}");
                        std::process::exit(2);
                    }
                };
            }
            config.warrants = Some(warranted);
        }
        "spoiler" => {
            // the patched peer: it advertises wire.authz=1, and judges nothing of its own
            config
                .resource_hints
                .insert(warrants::AUTHZ_HINT, warrants::AUTHZ_HINT_VALUE);
        }
        _ => {}
    }
    let peer = match Peer::start(config).await {
        Ok(peer) => peer,
        Err(error) => {
            emit(
                "error",
                json!({"message": format!("the join failed: {error}")}),
            );
            std::process::exit(1);
        }
    };
    emit(
        "ready",
        json!({"peer": identity.peer_id(), "agent": agent, "mode": mode}),
    );

    // Standard input on a thread of its own, one line at a time over a channel.
    let (lines_tx, mut lines) = tokio::sync::mpsc::channel::<String>(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if lines_tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs_f64(max_seconds);
    let mut book_told = false;
    // (allowed space, allowed id, forbidden space, forbidden id, until)
    let mut waiting: Option<(String, String, String, String, Instant)> = None;
    // (space, ids, until)
    let mut holding: Option<(String, Vec<String>, Instant)> = None;
    // (kinds, until)
    let mut counting: Option<(Vec<String>, Instant)> = None;
    while Instant::now() < deadline {
        for space in SPACES {
            match peer.pull_space(space).await {
                // SPEC §7.5a (AZ-E-04): a closed space this peer neither reads nor writes is not
                // attached once the book counts; that is the warrants working, not an error.
                Ok(()) | Err(PeerError::NotAdmitted { .. }) => {}
                Err(error) => emit(
                    "error",
                    json!({"message": format!("the pull of {space} failed: {error}")}),
                ),
            }
        }
        if !book_told {
            let reader = agent.clone();
            if let Some(Some((version, roles))) = peer
                .warrants(move |index, now| {
                    let version = index.book(now).map(|book| book.version)?;
                    Some((version, index.roles(&reader, now)))
                })
                .await
            {
                book_told = true;
                emit("book", json!({"version": version, "roles": roles}));
            }
        }
        if let Some((space, allowed, other, forbidden, until)) = waiting.clone() {
            let refused = refusals_in(&peer, &other).await;
            let allowed_held = holds(&peer, &space, &allowed).await;
            if (allowed_held && !refused.is_empty()) || Instant::now() > until {
                let forbidden_held = holds(&peer, &other, &forbidden).await;
                emit(
                    "expect",
                    json!({"allowed": allowed, "allowedHeld": allowed_held, "forbidden": forbidden,
                           "forbiddenHeld": forbidden_held, "refusals": refused}),
                );
                waiting = None;
            }
        }
        if let Some((space, ids, until)) = holding.clone() {
            let held = held_ids(&peer, &space).await;
            if ids.iter().all(|id| held.contains_key(id)) || Instant::now() > until {
                let mut sorted: Vec<&String> = held.keys().collect();
                sorted.sort();
                emit(
                    "held",
                    json!({"space": space, "ids": sorted, "fingerprints": held}),
                );
                holding = None;
            }
        }
        if let Some((kinds, until)) = counting.clone() {
            let secrecy = peer.counters().await.secrecy;
            if kinds
                .iter()
                .all(|kind| secrecy.withheld.get(kind).copied().unwrap_or(0) > 0)
                || Instant::now() > until
            {
                emit(
                    "withheld",
                    json!({"withheld": secrecy.withheld, "byStream": secrecy.withheld_by_stream}),
                );
                counting = None;
            }
        }
        let line = match tokio::time::timeout(Duration::from_millis(250), lines.recv()).await {
            Err(_) => continue, // no command within the tick
            Ok(None) => break,  // end of input
            Ok(Some(line)) => line,
        };
        let line = line.trim().to_owned();
        let words: Vec<&str> = line.splitn(4, ' ').collect();
        match words.as_slice() {
            ["exit"] => break,
            ["write", space, type_name, text] => {
                let mut payload = Map::new();
                payload.insert("text", *text);
                match peer
                    .write_entry(
                        space,
                        type_name,
                        Value::Map(payload),
                        600_000,
                        Map::new(),
                        None,
                    )
                    .await
                {
                    Ok(id) => emit(
                        "wrote",
                        json!({"space": space, "type": type_name, "id": id}),
                    ),
                    Err(refusal @ PeerError::NotAdmitted { .. }) => emit(
                        "refused",
                        json!({"space": space, "type": type_name, "message": refusal.to_string()}),
                    ),
                    Err(error) => emit("error", json!({"message": error.to_string()})),
                }
            }
            ["writebig", space, type_name, rest] => {
                let Some((size, prefix)) = rest.split_once(' ') else {
                    emit("error", json!({"message": format!("writebig needs a size and a prefix: {line}")}));
                    continue;
                };
                let Ok(size) = size.parse::<usize>() else {
                    emit("error", json!({"message": format!("writebig: the size does not read: {line}")}));
                    continue;
                };
                let mut payload = Map::new();
                payload.insert("text", format!("{prefix}{}", "y".repeat(size)));
                match peer
                    .write_entry(space, type_name, Value::Map(payload), 600_000, Map::new(), None)
                    .await
                {
                    Ok(id) => {
                        let payload_ref = peer.space_states(space).await.iter().find_map(|state| {
                            let record = state.get("record")?;
                            (record.get("entryId").and_then(Value::as_str) == Some(id.as_str()))
                                .then(|| record.get("payloadRef").and_then(Value::as_str).map(str::to_owned))
                                .flatten()
                        });
                        emit(
                            "wrote",
                            json!({"space": space, "type": type_name, "id": id, "payloadRef": payload_ref}),
                        );
                    }
                    Err(error) => emit("error", json!({"message": error.to_string()})),
                }
            }
            ["held", space] => {
                holding = Some(((*space).to_owned(), Vec::new(), Instant::now() + Duration::from_secs(30)));
            }
            ["held", space, ids] => {
                let ids = ids.split(',').filter(|id| !id.is_empty()).map(str::to_owned).collect();
                holding = Some(((*space).to_owned(), ids, Instant::now() + Duration::from_secs(30)));
            }
            ["read", space, agent, type_name] => {
                let mut fields = read_as(&peer, space, agent, type_name).await;
                let read_refusals: u64 = refusals_in(&peer, space)
                    .await
                    .iter()
                    .filter(|(key, _)| key.starts_with(&format!("{space}|read|")))
                    .filter_map(|(_, n)| n.as_u64())
                    .sum();
                if let Json::Object(fields) = &mut fields {
                    fields.insert("space".into(), json!(space));
                    fields.insert("agent".into(), json!(identity.agent(agent)));
                    fields.insert("readRefusals".into(), json!(read_refusals));
                }
                emit("read", fields);
            }
            ["attempt", space, cid, ids] => {
                let ids = ids
                    .split(',')
                    .filter(|id| !id.is_empty() && *id != "-")
                    .map(str::to_owned)
                    .collect();
                match attempt(&peer, space, cid, ids).await {
                    Ok(kinds) => emit("attempted", json!({"space": space, "kinds": kinds})),
                    Err(error) => emit("error", json!({"message": format!("the attempt failed: {error}")})),
                }
            }
            ["withheld"] => counting = Some((Vec::new(), Instant::now() + Duration::from_secs(30))),
            ["withheld", kinds] => {
                let kinds = kinds.split(',').filter(|k| !k.is_empty()).map(str::to_owned).collect();
                counting = Some((kinds, Instant::now() + Duration::from_secs(30)));
            }
            ["expect", space, allowed, rest] => {
                let rest: Vec<&str> = rest.split(' ').collect();
                if let [other, forbidden] = rest.as_slice() {
                    waiting = Some((
                        (*space).to_owned(),
                        (*allowed).to_owned(),
                        (*other).to_owned(),
                        (*forbidden).to_owned(),
                        Instant::now() + Duration::from_secs(30),
                    ));
                } else {
                    emit(
                        "error",
                        json!({"message": format!("expect needs two more words: {line}")}),
                    );
                }
            }
            [""] => {}
            _ => emit(
                "error",
                json!({"message": format!("unknown command: {line}")}),
            ),
        }
    }
    let _ = peer.close().await;
    emit("done", json!({}));
}
