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

//! The fleet model service: call a model another peer serves, stream its answer, and serve a
//! model of your own, over the records and protocol of the Java model servers and clients (Spring
//! AI's and LangChain4j's `FleetChatModel` and `ModelServer`), so any of them answers a Rust
//! caller and a Rust server answers any of them.
//!
//! - [`records`]: the wire records, [`Entry`](crate::Entry) types under the Java schema names.
//! - [`ModelClient`]: [`ModelClient::chat`] writes a [`ModelRequest`] into the model space
//!   (`model-requests`) and takes the [`ModelResponse`] a trusted server answers;
//!   [`ModelClient::stream`] assembles the server's [`ModelChunk`]s, starts over when another
//!   server takes the request after the first died, and writes a [`ModelCancel`] when the caller
//!   cancels or the time runs out.
//! - [`ModelServer`]: serves named models with functions the host gives ([`Served`]), one take
//!   at a time per worker, streaming when asked. A server never runs tools: tool calls go back to
//!   the caller.
//! - The session log ([`crate::sessions`]) keeps a conversation every framework reads.
//!
//! Messages are [`WireMessage`]s, and a [`Reply`] holds the answer's message whole, so handing
//! `reply.message` back as the next turn's assistant message carries its reasoning and the
//! provider's signature unchanged.
//!
//! ```no_run
//! # async fn run(fleet: agentspaces::space::Fleet) -> Result<(), agentspaces::models::ModelError> {
//! use agentspaces::models::{ModelClient, WireMessage};
//!
//! let models = ModelClient::new(&fleet);
//! let question = WireMessage::user("Which way to Basel?");
//! let reply = models.chat("thinker", &[question.clone()], None, &[]).await?;
//! println!("{} (served by {})", reply.text(), reply.served_by);
//! for part in reply.reasoning() {
//!     println!("reasoned: {}", part.text);
//! }
//! let next = models
//!     .chat("thinker", &[question, reply.message.clone(), WireMessage::user("And after that?")], None, &[])
//!     .await?;
//! # let _ = next;
//! # Ok(())
//! # }
//! ```

pub mod records;

mod client;
mod server;

use std::time::Duration;

pub use client::{DEFAULT_TIMEOUT, ModelClient, ModelStream, StreamEvent, Trust};
pub use records::{
    ConversationSnapshot, ModelAttempt, ModelCancel, ModelChunk, ModelRequest, ModelResponse,
    ModelUsage, ModelUsageTotal, SessionEventRecord, SessionLock, SessionRecord, WireGeneration,
    WireMedia, WireMessage, WireOptions, WirePart, WirePayload, WireToolCall, WireToolDefinition,
    WireToolResponse, WireUsage,
};
pub use server::{
    Answer, Delta, Deltas, ModelCall, ModelServer, ModelServerBuilder, Served, StreamEnd,
};

use crate::entry::EntryError;
use crate::space::SpaceError;

/// The model service's space unless told otherwise, as in the Java clients and servers.
pub const DEFAULT_SPACE: &str = "model-requests";

/// Why a model call, a stream, or a session verb failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// A space verb failed.
    #[error(transparent)]
    Space(#[from] SpaceError),
    /// A record did not encode or decode.
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// No trusted server answered in time.
    #[error(
        "no trusted model server answered request {request_id} (model '{model}') within {timeout:?}; \
         a model server serves only the models it names"
    )]
    NoAnswer {
        /// The request.
        request_id: String,
        /// The model asked for.
        model: String,
        /// How long the call waited.
        timeout: Duration,
    },
    /// The server answered with an error.
    #[error("model server {served_by} failed: {error}")]
    Server {
        /// The serving peer.
        served_by: String,
        /// What it said.
        error: String,
    },
    /// A stream did not finish in time; a [`ModelCancel`] was written.
    #[error("model stream {request_id} did not finish within {timeout:?}")]
    StreamTimeout {
        /// The request.
        request_id: String,
        /// How long the stream waited.
        timeout: Duration,
    },
    /// The caller cancelled the stream; a [`ModelCancel`] was written.
    #[error("model stream {request_id} was cancelled")]
    Cancelled {
        /// The request.
        request_id: String,
    },
    /// A session's lock was not free in time.
    #[error("session {session} is busy: its lock was not free within {wait:?}")]
    SessionBusy {
        /// The session.
        session: String,
        /// How long the append waited.
        wait: Duration,
    },
}

/// A model's answer: the message whole, and where it came from.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Reply {
    /// The assistant message, every part kept: hand it back as the next turn's message.
    pub message: WireMessage,
    /// Why the model stopped (`STOP`, `TOOL_CALLS`, ...).
    pub finish_reason: Option<String>,
    /// The model that answered.
    pub model: String,
    /// The serving peer.
    pub served_by: String,
    /// The attempt that answered (1 unless a server died).
    pub attempt: i32,
    /// Token counts.
    pub usage: Option<WireUsage>,
    /// The request answered.
    pub request_id: String,
}

impl Reply {
    /// A reply from a server's response: its first generation with an output.
    pub fn from_response(response: &ModelResponse) -> Reply {
        let generation = response.generations.iter().find(|g| g.output.is_some());
        Reply {
            message: generation
                .and_then(|g| g.output.clone())
                .unwrap_or_else(|| WireMessage::assistant("")),
            finish_reason: generation.and_then(|g| g.finish_reason.clone()),
            model: response.model.clone(),
            served_by: response.served_by.clone(),
            attempt: response.attempt,
            usage: response.usage,
            request_id: response.request_id.clone(),
        }
    }

    /// The answer's text.
    pub fn text(&self) -> String {
        self.message.content()
    }

    /// The reasoning parts, with their provider payloads.
    pub fn reasoning(&self) -> impl Iterator<Item = &WirePart> {
        self.message.reasoning()
    }

    /// The reasoning text, the parts joined by blank lines; empty when the model did not reason.
    pub fn thinking(&self) -> String {
        self.reasoning()
            .map(|p| p.text.as_str())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// The tool calls the model asks the caller to run.
    pub fn tool_calls(&self) -> &[WireToolCall] {
        &self.message.tool_calls
    }
}

/// A fresh random id in the form of a version 4 UUID (`8-4-4-4-12` hex digits), as the Java
/// clients make request, event, and session ids.
pub fn random_id() -> String {
    let mut bytes = agentspaces_wire::crypto::port()
        .random_bytes(16)
        .unwrap_or_else(|_| fallback_bytes());
    bytes.resize(16, 0);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Bytes for an id when the system's random source fails: the clock and a counter, unique in
/// this process.
fn fallback_bytes() -> Vec<u8> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    let mut bytes = nanos.to_be_bytes().to_vec();
    bytes.extend(COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_are_version_4_uuids() {
        let id = random_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(random_id(), id);
    }

    #[test]
    fn a_reply_reads_the_first_generation_with_an_output() {
        let message = WireMessage::assistant_with(
            "answer",
            vec![],
            vec![
                WirePart::reasoning("first", None),
                WirePart::reasoning("second", None),
            ],
        );
        let response = ModelResponse {
            request_id: "r".into(),
            model: "m".into(),
            generations: vec![
                WireGeneration {
                    output: None,
                    finish_reason: Some("LENGTH".into()),
                },
                WireGeneration {
                    output: Some(message.clone()),
                    finish_reason: Some("STOP".into()),
                },
            ],
            served_by: "p".into(),
            attempt: 2,
            ..ModelResponse::default()
        };
        let reply = Reply::from_response(&response);
        assert_eq!(reply.message, message);
        assert_eq!(reply.finish_reason.as_deref(), Some("STOP"));
        assert_eq!(reply.text(), "answer");
        assert_eq!(reply.thinking(), "first\n\nsecond");
        assert_eq!(reply.attempt, 2);
    }
}
