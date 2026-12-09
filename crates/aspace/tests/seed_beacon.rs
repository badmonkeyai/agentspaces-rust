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
//! `aspace seed --http` serves the group's signed beacon document, and a visitor that knows only
//! the group's id and that URL joins through the bootstrap chain, with no `--seeds`.

use crate::support;

use std::io::{Read, Write};
use std::net::TcpStream;

use agentspaces::wire::beacon::BeaconDocument;
use serde_json::Value as Json;
use support::*;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn get(address: &str, path: &str) -> Vec<u8> {
    get_in_pieces(address, path, false)
}

/// A GET whose request head, `pieces` set, reaches the beacon in two writes 50 ms apart: the
/// spoiler of a server that answered its first read alone (a 404 with no body to "GET ").
fn get_in_pieces(address: &str, path: &str, pieces: bool) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("the beacon answers");
    if pieces {
        stream.write_all(b"GET ").unwrap();
        stream.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        write!(stream, "{path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").unwrap();
    } else {
        write!(stream, "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").unwrap();
    }
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let at = response.windows(4).position(|w| w == b"\r\n\r\n").expect("a head") + 4;
    response[at..].to_vec()
}

#[test]
fn a_visitor_joins_through_the_seeds_beacon_document_with_no_seed_list() {
    let scratch = Scratch::new("seed-beacon");
    let keys = scratch.path().join("seed").display().to_string();
    let http = format!("127.0.0.1:{}", free_port());
    let mut command = bare_aspace(&scratch);
    command
        .args(["--profile", "dev-local", "--keystore", &keys, "seed", "--found", "demo", "--listen", "tcp://127.0.0.1:0", "--http", &http]);
    let mut seed = Running::spawn(command);
    let line: Json = seed.out_until("the listening line", |json| json["event"] == "listening");
    let join = line["join"].as_str().expect("join").to_owned();

    let mut body = Vec::new();
    for _ in 0..50 {
        if let Ok(stream) = TcpStream::connect(&http) {
            drop(stream);
            body = get(&http, "/.well-known/agentspaces/beacon.json");
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let document = BeaconDocument::parse(&body).expect("a beacon document");
    assert!(agentspaces::wire::beacon::verify_document(&document, None).expect("verifies").is_some(), "signed");
    let group = &document.groups[0];
    assert_eq!(group.name, "demo");
    assert_eq!(group.id.as_deref(), Some(join.as_str()));
    assert!(group.founding.as_deref().is_some_and(|f| !f.is_empty()), "the seed's own founding travels");
    assert!(group.seeds.iter().any(|s| s.transport.as_deref() == Some("tcp")), "{:?}", group.seeds);
    let pieces = get_in_pieces(&http, "/.well-known/agentspaces/beacon.json", true);
    let again = BeaconDocument::parse(&pieces).expect("the document, to a request head sent in pieces");
    assert_eq!(again.groups[0].id, group.id);

    let visitor_keys = scratch.path().join("visitor").display().to_string();
    let url = format!("http://{http}/.well-known/agentspaces/beacon.json");
    let mut visitor = bare_aspace(&scratch);
    visitor.args(["--no-daemon", "--keystore", &visitor_keys, "--profile", "dev-local", "--join", &join, "--beacon", &url, "status"]);
    let output = visit(visitor);
    assert!(
        output.status.success(),
        "the visitor joined through the beacon alone: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    seed.signal("-TERM");
    let _ = seed.finish();
}
