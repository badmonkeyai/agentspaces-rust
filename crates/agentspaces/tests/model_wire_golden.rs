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

//! The model service's records against the Java golden vectors: every vector of
//! `agentspaces-model-wire/src/main/resources/wire-golden.properties` (beside this repository in
//! the AgentSpaces workspace) decodes strictly, re-encodes to the same bytes as a plain value,
//! and reads into its Rust record, which writes the same bytes again.
//!
//! When the file is not there (a clone of this repository alone), the test says so and passes,
//! unless `ASPACE_INTEROP_REQUIRED=1` is set, in which case it fails.

use std::path::PathBuf;

use agentspaces::entry::{Entry, from_value};
use agentspaces::models::{
    ConversationSnapshot, ModelAttempt, ModelCancel, ModelChunk, ModelRequest, ModelResponse,
    ModelUsage, ModelUsageTotal, SessionEventRecord, SessionLock, SessionRecord,
};
use agentspaces::wire::cbor::{self, Value};

fn golden_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../agentspaces-model-wire/src/main/resources/wire-golden.properties")
}

fn required() -> bool {
    std::env::var("ASPACE_INTEROP_REQUIRED").as_deref() == Ok("1")
}

/// The vectors, `name=hex` lines, in file order.
fn vectors() -> Option<Vec<(String, Vec<u8>)>> {
    let text = match std::fs::read_to_string(golden_file()) {
        Ok(text) => text,
        Err(error) => {
            assert!(
                !required(),
                "ASPACE_INTEROP_REQUIRED=1 but {} is not readable: {error}",
                golden_file().display()
            );
            eprintln!("skipped: {} is not here ({error})", golden_file().display());
            return None;
        }
    };
    Some(
        text.lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (name, hex) = line.split_once('=').expect("name=hex");
                (
                    name.trim().to_owned(),
                    hex::decode(hex.trim()).expect("hex"),
                )
            })
            .collect(),
    )
}

/// Reads `value` as `T` and writes it back.
fn through<T: Entry + std::fmt::Debug>(value: &Value) -> Vec<u8> {
    let record: T = from_value(value).unwrap_or_else(|e| panic!("{}: {e}", T::SCHEMA));
    cbor::encode(&record.to_payload().expect("encode"))
}

fn typed_bytes(name: &str, value: &Value) -> Vec<u8> {
    match name.split('_').next().expect("a name") {
        "ModelRequest" => through::<ModelRequest>(value),
        "ModelResponse" => through::<ModelResponse>(value),
        "ModelChunk" => through::<ModelChunk>(value),
        "ModelCancel" => through::<ModelCancel>(value),
        "ModelAttempt" => through::<ModelAttempt>(value),
        "ModelUsage" => through::<ModelUsage>(value),
        "ModelUsageTotal" => through::<ModelUsageTotal>(value),
        "ConversationSnapshot" => through::<ConversationSnapshot>(value),
        "SessionRecord" => through::<SessionRecord>(value),
        "SessionEventRecord" => through::<SessionEventRecord>(value),
        "SessionLock" => through::<SessionLock>(value),
        other => panic!("no Rust record for the vector {other}"),
    }
}

#[test]
fn every_vector_round_trips_byte_for_byte() {
    let Some(vectors) = vectors() else {
        return;
    };
    assert_eq!(vectors.len(), 11, "the eleven records");
    for (name, bytes) in &vectors {
        let value = cbor::decode(bytes).unwrap_or_else(|e| panic!("{name} decodes strictly: {e}"));
        assert_eq!(&cbor::encode(&value), bytes, "{name} as a plain value");
        assert_eq!(
            &typed_bytes(name, &value),
            bytes,
            "{name} through its record"
        );
    }
}

#[test]
fn the_vectors_read_as_java_wrote_them() {
    let Some(vectors) = vectors() else {
        return;
    };
    let get = |name: &str| {
        let bytes = &vectors.iter().find(|(n, _)| n == name).expect(name).1;
        cbor::decode(bytes).expect("decode")
    };
    let request: ModelRequest = from_value(&get("ModelRequest")).expect("request");
    assert_eq!(request.request_id, "req-1");
    assert!(request.stream);
    assert_eq!(
        request.messages[0].media[0].data.as_deref(),
        Some(&[1u8, 2, 3][..])
    );
    let options = request.options.expect("options");
    assert_eq!(options.temperature, Some(0.2));
    assert_eq!(options.max_tokens, Some(512));
    let assistant = &request.messages[1];
    let reasoning: Vec<_> = assistant.reasoning().collect();
    assert_eq!(reasoning[0].text, "price the order first");
    assert_eq!(reasoning[0].summary, "pricing");
    assert_eq!(
        reasoning[0].payload.as_ref().map(|p| p.data.as_str()),
        Some("sig-abc")
    );
    assert_eq!(
        assistant.parts[1]
            .tool_call
            .as_ref()
            .map(|c| c.name.as_str()),
        Some("fleet_pricer")
    );

    let record: SessionRecord = from_value(&get("SessionRecord")).expect("record");
    assert_eq!(
        record.created_at.as_deref(),
        Some("2026-12-04T10:15:30.123456Z")
    );
    assert_eq!(
        record.metadata.get("agentName").map(String::as_str),
        Some("\"analyst\"")
    );

    let event: SessionEventRecord = from_value(&get("SessionEventRecord_message")).expect("event");
    assert_eq!(event.timestamp.as_deref(), Some("2026-12-04T10:15:31.500Z"));
    assert_eq!(event.message_type, "ASSISTANT");
    assert!(event.message.is_some());

    let chunk: ModelChunk = from_value(&get("ModelChunk")).expect("chunk");
    assert_eq!((chunk.attempt, chunk.seq, chunk.last), (1, 3, false));
    assert_eq!(chunk.usage, None);
}
