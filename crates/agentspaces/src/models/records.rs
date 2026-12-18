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

//! The model service's records, as the Java `ai.badmonkey.agentspaces.springai.model.wire`
//! records write them.
//!
//! Each top-level record is an [`Entry`] under the Java schema name (the binary class name and
//! `#v1`); the nested ones (`Wire*`) travel inside them as maps. Fields are in the Java record's
//! component order, so [`entry::to_value`](crate::entry::to_value) writes the bytes Jackson writes:
//! collections Java normalises to empty are written empty, strings it normalises to `""` are
//! written `""`, and every other absent value is written as a null. Instants are Java's ISO-8601
//! text (`"2026-12-04T10:15:31.500Z"`), kept as `String`s.
//!
//! Reading is lenient: a missing field is its default, and a null where Rust keeps a plain value
//! (a list, a map, a string) reads as its default too.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::entry::Entry;

/// The package of the Java records: every schema name starts with it.
pub const JAVA_PACKAGE: &str = "ai.badmonkey.agentspaces.springai.model.wire";

/// A null read as the type's default (serde's `default` covers a missing field).
fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A part's kind, `"unknown"` when null or missing (Java `WirePart`'s normalisation).
fn part_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<String>::deserialize(deserializer)?
            .unwrap_or_else(|| WirePart::UNKNOWN.to_owned()),
    )
}

/// Text to text, written in the canonical key order (Java `Map<String, String>`).
pub type StringMap = BTreeMap<String, String>;

// ---------------------------------------------------------------------------------------------
// The nested records

/// A tool call a model asks for (Java `WireToolCall`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireToolCall {
    /// The call's id, which its result names.
    #[serde(deserialize_with = "nullable")]
    pub id: String,
    /// The call's type, `"function"`.
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub call_type: String,
    /// The tool's name.
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    /// The arguments, JSON text.
    #[serde(deserialize_with = "nullable")]
    pub arguments: String,
}

impl WireToolCall {
    /// A function call.
    pub fn function(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> WireToolCall {
        WireToolCall {
            id: id.into(),
            call_type: "function".to_owned(),
            name: name.into(),
            arguments: arguments.into(),
        }
    }
}

/// A tool's result (Java `WireToolResponse`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireToolResponse {
    /// The id of the call it answers.
    #[serde(deserialize_with = "nullable")]
    pub id: String,
    /// The tool's name.
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    /// The result, as text.
    #[serde(deserialize_with = "nullable")]
    pub response_data: String,
    /// Whether the tool failed.
    #[serde(deserialize_with = "nullable")]
    pub is_error: bool,
    /// The result's parts, when it carries more than text.
    #[serde(deserialize_with = "nullable")]
    pub content: Vec<WirePart>,
}

/// A media attachment (Java `WireMedia`): inline bytes or a URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireMedia {
    /// The MIME type.
    #[serde(deserialize_with = "nullable")]
    pub mime_type: String,
    /// A name, if any.
    pub name: Option<String>,
    /// The inline bytes, if any (a CBOR byte string, Java `byte[]`).
    #[serde(with = "serde_bytes")]
    pub data: Option<Vec<u8>>,
    /// A URL, if any.
    pub url: Option<String>,
}

/// A provider's opaque payload on a part (Java `WirePayload`): a reasoning signature, say,
/// carried unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WirePayload {
    /// The provider that wrote it (`"anthropic"`).
    #[serde(deserialize_with = "nullable")]
    pub provider: String,
    /// What it is (`"signature"`).
    #[serde(deserialize_with = "nullable")]
    pub kind: String,
    /// The data, as the provider gave it.
    #[serde(deserialize_with = "nullable")]
    pub data: String,
}

impl WirePayload {
    /// A payload.
    pub fn new(
        provider: impl Into<String>,
        kind: impl Into<String>,
        data: impl Into<String>,
    ) -> WirePayload {
        WirePayload {
            provider: provider.into(),
            kind: kind.into(),
            data: data.into(),
        }
    }
}

/// One part of a message, in order (Java `WirePart`): text, reasoning, a tool call or result,
/// media, or a part this reader does not know, kept as it came.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WirePart {
    /// One of [`WirePart::KINDS`].
    #[serde(deserialize_with = "part_kind")]
    pub kind: String,
    /// The part's text (`""` when it has none).
    #[serde(deserialize_with = "nullable")]
    pub text: String,
    /// A reasoning part's summary (`""` when it has none).
    #[serde(deserialize_with = "nullable")]
    pub summary: String,
    /// A tool-call part's call.
    pub tool_call: Option<WireToolCall>,
    /// A tool-result part's result.
    pub tool_result: Option<WireToolResponse>,
    /// A media part's media.
    pub media: Option<WireMedia>,
    /// The provider's payload, carried unchanged.
    pub payload: Option<WirePayload>,
    /// Attributes, text to text (`partial=true` marks a streamed reasoning delta).
    #[serde(deserialize_with = "nullable")]
    pub attributes: StringMap,
    /// An unknown part's origin (`""` otherwise).
    #[serde(deserialize_with = "nullable")]
    pub origin: String,
    /// An unknown part's kind at its origin (`""` otherwise).
    #[serde(deserialize_with = "nullable")]
    pub origin_kind: String,
}

impl Default for WirePart {
    fn default() -> WirePart {
        WirePart {
            kind: WirePart::UNKNOWN.to_owned(),
            text: String::new(),
            summary: String::new(),
            tool_call: None,
            tool_result: None,
            media: None,
            payload: None,
            attributes: StringMap::new(),
            origin: String::new(),
            origin_kind: String::new(),
        }
    }
}

impl WirePart {
    /// A text part.
    pub const TEXT: &'static str = "text";
    /// A reasoning part.
    pub const REASONING: &'static str = "reasoning";
    /// A tool call.
    pub const TOOL_CALL: &'static str = "tool-call";
    /// A tool result.
    pub const TOOL_RESULT: &'static str = "tool-result";
    /// Media.
    pub const MEDIA: &'static str = "media";
    /// A part of a kind this reader does not know.
    pub const UNKNOWN: &'static str = "unknown";
    /// Every kind.
    pub const KINDS: [&'static str; 6] = [
        Self::TEXT,
        Self::REASONING,
        Self::TOOL_CALL,
        Self::TOOL_RESULT,
        Self::MEDIA,
        Self::UNKNOWN,
    ];
    /// The attribute that marks a streamed reasoning delta.
    pub const PARTIAL: &'static str = "partial";

    /// A text part.
    pub fn text(text: impl Into<String>) -> WirePart {
        WirePart {
            kind: Self::TEXT.to_owned(),
            text: text.into(),
            ..WirePart::default()
        }
    }

    /// A whole reasoning part, with the provider's payload (its signature) when there is one.
    pub fn reasoning(text: impl Into<String>, payload: Option<WirePayload>) -> WirePart {
        WirePart {
            kind: Self::REASONING.to_owned(),
            text: text.into(),
            payload,
            ..WirePart::default()
        }
    }

    /// A streamed reasoning delta: a reasoning part with `partial=true` (and `partIndex=0`), as
    /// the Java model servers stream a model's thinking.
    pub fn reasoning_delta(text: impl Into<String>) -> WirePart {
        let mut part = WirePart::reasoning(text, None);
        part.attributes
            .insert("partIndex".to_owned(), "0".to_owned());
        part.attributes
            .insert(Self::PARTIAL.to_owned(), "true".to_owned());
        part
    }

    /// A tool-call part.
    pub fn tool_call(call: WireToolCall) -> WirePart {
        WirePart {
            kind: Self::TOOL_CALL.to_owned(),
            tool_call: Some(call),
            ..WirePart::default()
        }
    }

    /// Whether this is a reasoning part.
    pub fn is_reasoning(&self) -> bool {
        self.kind == Self::REASONING
    }

    /// Whether this is a streamed delta (`partial=true`).
    pub fn is_partial(&self) -> bool {
        self.attributes.get(Self::PARTIAL).map(String::as_str) == Some("true")
    }
}

/// One message of a conversation (Java `WireMessage`): the flat fields every reader knows, and
/// the ordered parts that keep what the flat view cannot (reasoning and its provider payload).
///
/// A message read from the fleet keeps every part, so handing a reply back as the next turn's
/// assistant message carries its reasoning, payload unchanged.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireMessage {
    /// `"user"`, `"assistant"`, `"system"`, or `"tool"`.
    #[serde(deserialize_with = "nullable")]
    pub role: String,
    /// The text, if any.
    pub text: Option<String>,
    /// The tool calls an assistant message asks for.
    #[serde(deserialize_with = "nullable")]
    pub tool_calls: Vec<WireToolCall>,
    /// The results a tool message carries.
    #[serde(deserialize_with = "nullable")]
    pub tool_responses: Vec<WireToolResponse>,
    /// Attached media.
    #[serde(deserialize_with = "nullable")]
    pub media: Vec<WireMedia>,
    /// Metadata, text to text.
    #[serde(deserialize_with = "nullable")]
    pub metadata: StringMap,
    /// Every part in order; empty when the flat fields say it all.
    #[serde(deserialize_with = "nullable")]
    pub parts: Vec<WirePart>,
}

impl WireMessage {
    fn of(role: &str, text: impl Into<String>) -> WireMessage {
        WireMessage {
            role: role.to_owned(),
            text: Some(text.into()),
            ..WireMessage::default()
        }
    }

    /// A user message.
    pub fn user(text: impl Into<String>) -> WireMessage {
        Self::of("user", text)
    }

    /// A system message.
    pub fn system(text: impl Into<String>) -> WireMessage {
        Self::of("system", text)
    }

    /// A plain assistant message.
    pub fn assistant(text: impl Into<String>) -> WireMessage {
        Self::of("assistant", text)
    }

    /// An assistant message with tool calls and parts (reasoning, say). With no parts it is the
    /// flat message. With parts, the parts are made complete, since a Java reader rebuilds a
    /// message that has parts from its parts alone: a text part and the tool calls' parts are
    /// added after them unless the parts already hold text or calls.
    pub fn assistant_with(
        text: impl Into<String>,
        tool_calls: Vec<WireToolCall>,
        parts: Vec<WirePart>,
    ) -> WireMessage {
        let text = text.into();
        let mut parts = parts;
        if !parts.is_empty() {
            if !text.is_empty() && !parts.iter().any(|p| p.kind == WirePart::TEXT) {
                parts.push(WirePart::text(text.clone()));
            }
            if !parts.iter().any(|p| p.kind == WirePart::TOOL_CALL) {
                parts.extend(tool_calls.iter().cloned().map(WirePart::tool_call));
            }
        }
        WireMessage {
            role: "assistant".to_owned(),
            text: Some(text),
            tool_calls,
            parts,
            ..WireMessage::default()
        }
    }

    /// A tool message carrying one result.
    pub fn tool_result(
        id: impl Into<String>,
        name: impl Into<String>,
        response: impl Into<String>,
    ) -> WireMessage {
        WireMessage {
            role: "tool".to_owned(),
            tool_responses: vec![WireToolResponse {
                id: id.into(),
                name: name.into(),
                response_data: response.into(),
                ..WireToolResponse::default()
            }],
            ..WireMessage::default()
        }
    }

    /// The message's text: the flat text, or its text parts joined when the flat text is empty.
    pub fn content(&self) -> String {
        match self.text.as_deref() {
            Some(text) if !text.is_empty() => text.to_owned(),
            _ => self
                .parts
                .iter()
                .filter(|p| p.kind == WirePart::TEXT)
                .map(|p| p.text.as_str())
                .collect(),
        }
    }

    /// The reasoning parts, in order.
    pub fn reasoning(&self) -> impl Iterator<Item = &WirePart> {
        self.parts.iter().filter(|p| p.is_reasoning())
    }

    /// The session log's message type of this message's role: `USER`, `ASSISTANT`, `SYSTEM`, or
    /// `TOOL` (any other role is `USER`, as in the Java stores).
    pub fn message_type(&self) -> &'static str {
        match self.role.as_str() {
            "assistant" => "ASSISTANT",
            "system" => "SYSTEM",
            "tool" => "TOOL",
            _ => "USER",
        }
    }
}

/// A tool a caller offers the model (Java `WireToolDefinition`); the caller runs it, never the
/// server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireToolDefinition {
    /// The tool's name.
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    /// What it does.
    #[serde(deserialize_with = "nullable")]
    pub description: String,
    /// Its input's JSON schema, as text.
    #[serde(deserialize_with = "nullable")]
    pub input_schema: String,
}

/// Call options (Java `WireOptions`); `None` leaves a value to the server.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireOptions {
    /// The model.
    pub model: Option<String>,
    /// Sampling temperature.
    pub temperature: Option<f64>,
    /// The most tokens to generate.
    pub max_tokens: Option<i32>,
    /// Nucleus sampling.
    pub top_p: Option<f64>,
    /// Top-k sampling.
    pub top_k: Option<i32>,
    /// Frequency penalty.
    pub frequency_penalty: Option<f64>,
    /// Presence penalty.
    pub presence_penalty: Option<f64>,
    /// Stop sequences.
    pub stop_sequences: Option<Vec<String>>,
    /// Provider extras, text to text; a server applies only those it accepts.
    #[serde(deserialize_with = "nullable")]
    pub extra: StringMap,
}

/// One generation of an answer (Java `WireGeneration`): an output message and why it stopped.
/// In a stream chunk, a delta.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireGeneration {
    /// The output.
    pub output: Option<WireMessage>,
    /// `STOP`, `TOOL_CALLS`, `LENGTH`, ...
    pub finish_reason: Option<String>,
}

/// Token counts (Java `WireUsage`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WireUsage {
    /// Prompt tokens.
    pub prompt_tokens: Option<i32>,
    /// Completion tokens.
    pub completion_tokens: Option<i32>,
    /// All tokens.
    pub total_tokens: Option<i32>,
}

impl WireUsage {
    /// Usage of the three counts.
    pub fn new(prompt: i32, completion: i32, total: i32) -> WireUsage {
        WireUsage {
            prompt_tokens: Some(prompt),
            completion_tokens: Some(completion),
            total_tokens: Some(total),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The entries

/// A model call (Java `ModelRequest`), written into the model space; a server serving `model`
/// takes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelRequest#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelRequest {
    /// The call's id, which every answer names.
    #[serde(deserialize_with = "nullable")]
    pub request_id: String,
    /// The model asked for (`""` for the server's default).
    #[serde(deserialize_with = "nullable")]
    pub model: String,
    /// The conversation.
    #[serde(deserialize_with = "nullable")]
    pub messages: Vec<WireMessage>,
    /// Call options.
    pub options: Option<WireOptions>,
    /// The tools the caller offers.
    #[serde(deserialize_with = "nullable")]
    pub tools: Vec<WireToolDefinition>,
    /// Whether to stream the answer as chunks.
    #[serde(deserialize_with = "nullable")]
    pub stream: bool,
    /// The caller, for attribution.
    #[serde(deserialize_with = "nullable")]
    pub requester: String,
    /// The caller's run the call is made in (`<agent>:<entry id>`), for attribution; empty when none.
    #[serde(deserialize_with = "nullable")]
    pub run: String,
}

/// A model's answer (Java `ModelResponse`): the server completes the request's take with it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelResponse#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelResponse {
    /// The request answered.
    #[serde(deserialize_with = "nullable")]
    pub request_id: String,
    /// The model that answered.
    #[serde(deserialize_with = "nullable")]
    pub model: String,
    /// The generations.
    #[serde(deserialize_with = "nullable")]
    pub generations: Vec<WireGeneration>,
    /// Token counts.
    pub usage: Option<WireUsage>,
    /// Why the call failed, when it did.
    pub error: Option<String>,
    /// The serving peer.
    #[serde(deserialize_with = "nullable")]
    pub served_by: String,
    /// The attempt that answered (1 unless a server died).
    #[serde(deserialize_with = "nullable")]
    pub attempt: i32,
}

/// One chunk of a streamed answer (Java `ModelChunk`), short-leased.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelChunk#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelChunk {
    /// The request streamed.
    #[serde(deserialize_with = "nullable")]
    pub request_id: String,
    /// The serving attempt.
    #[serde(deserialize_with = "nullable")]
    pub attempt: i32,
    /// The chunk's place in its attempt, from 0.
    #[serde(deserialize_with = "nullable")]
    pub seq: i32,
    /// The deltas.
    #[serde(deserialize_with = "nullable")]
    pub deltas: Vec<WireGeneration>,
    /// Whether this is the attempt's last chunk.
    #[serde(deserialize_with = "nullable")]
    pub last: bool,
    /// Token counts, on the last chunk.
    pub usage: Option<WireUsage>,
    /// Why the stream failed, on the last chunk.
    pub error: Option<String>,
    /// The serving peer.
    #[serde(deserialize_with = "nullable")]
    pub served_by: String,
}

/// A caller's request to stop a stream (Java `ModelCancel`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelCancel#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelCancel {
    /// The request to stop.
    #[serde(deserialize_with = "nullable")]
    pub request_id: String,
    /// The caller.
    #[serde(deserialize_with = "nullable")]
    pub requester: String,
}

/// A server's claim on a request (Java `ModelAttempt`): the next attempt number goes to the next
/// server when one dies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelAttempt#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelAttempt {
    /// The request.
    #[serde(deserialize_with = "nullable")]
    pub request_id: String,
    /// The attempt, from 1.
    #[serde(deserialize_with = "nullable")]
    pub attempt: i32,
    /// The serving peer.
    #[serde(deserialize_with = "nullable")]
    pub served_by: String,
}

/// One model call's usage, as the fleet's usage ledger records it (Java `ModelUsage`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelUsage#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelUsage {
    /// The model.
    #[serde(deserialize_with = "nullable")]
    pub model: String,
    /// The provider.
    #[serde(deserialize_with = "nullable")]
    pub provider: String,
    /// Prompt tokens.
    #[serde(deserialize_with = "nullable")]
    pub prompt_tokens: i64,
    /// Completion tokens.
    #[serde(deserialize_with = "nullable")]
    pub completion_tokens: i64,
    /// All tokens.
    #[serde(deserialize_with = "nullable")]
    pub total_tokens: i64,
    /// The agent that called.
    #[serde(deserialize_with = "nullable")]
    pub agent: String,
    /// The peer that called.
    #[serde(deserialize_with = "nullable")]
    pub peer: String,
    /// The model the caller asked for.
    #[serde(deserialize_with = "nullable")]
    pub requested_model: String,
    /// Cache-read tokens.
    #[serde(deserialize_with = "nullable")]
    pub cache_read_tokens: i64,
    /// Cache-write tokens.
    #[serde(deserialize_with = "nullable")]
    pub cache_write_tokens: i64,
    /// The requester the call was made for.
    #[serde(deserialize_with = "nullable")]
    pub requester: String,
    /// The run it belongs to.
    #[serde(deserialize_with = "nullable")]
    pub run: String,
    /// How long it took.
    #[serde(deserialize_with = "nullable")]
    pub duration_millis: i64,
    /// The provider's response id.
    #[serde(deserialize_with = "nullable")]
    pub response_id: String,
}

/// A running usage total per model and peer (Java `ModelUsageTotal`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ModelUsageTotal#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ModelUsageTotal {
    /// The model.
    #[serde(deserialize_with = "nullable")]
    pub model: String,
    /// The peer.
    #[serde(deserialize_with = "nullable")]
    pub peer: String,
    /// Prompt tokens.
    #[serde(deserialize_with = "nullable")]
    pub prompt_tokens: i64,
    /// Completion tokens.
    #[serde(deserialize_with = "nullable")]
    pub completion_tokens: i64,
    /// All tokens.
    #[serde(deserialize_with = "nullable")]
    pub total_tokens: i64,
    /// Since when, epoch milliseconds.
    #[serde(deserialize_with = "nullable")]
    pub since_millis: i64,
    /// Cache-read tokens.
    #[serde(deserialize_with = "nullable")]
    pub cache_read_tokens: i64,
    /// Cache-write tokens.
    #[serde(deserialize_with = "nullable")]
    pub cache_write_tokens: i64,
}

/// A whole conversation as one entry (Java `ConversationSnapshot`), the form before the session
/// log; read for compatibility.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.ConversationSnapshot#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct ConversationSnapshot {
    /// The conversation.
    #[serde(deserialize_with = "nullable")]
    pub conversation_id: String,
    /// Its version.
    #[serde(deserialize_with = "nullable")]
    pub version: i64,
    /// Its messages.
    #[serde(deserialize_with = "nullable")]
    pub messages: Vec<WireMessage>,
}

/// A session's header (Java `SessionRecord`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.SessionRecord#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionRecord {
    /// The session.
    #[serde(deserialize_with = "nullable")]
    pub session_id: String,
    /// When it was created, ISO-8601.
    pub created_at: Option<String>,
    /// When it expires, ISO-8601.
    pub expires_at: Option<String>,
    /// Labels, text to JSON text (`agentName` = `"\"analyst\""`).
    #[serde(deserialize_with = "nullable")]
    pub metadata: StringMap,
}

/// One event of a session's log (Java `SessionEventRecord`): a `MESSAGE`, or a `COMPACTION`
/// boundary naming the events it keeps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.SessionEventRecord#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionEventRecord {
    /// The event's id.
    #[serde(deserialize_with = "nullable")]
    pub event_id: String,
    /// The session.
    #[serde(deserialize_with = "nullable")]
    pub session_id: String,
    /// Its place in the log, from 1.
    #[serde(deserialize_with = "nullable")]
    pub seq: i64,
    /// The append that wrote it.
    #[serde(deserialize_with = "nullable")]
    pub version: i64,
    /// When, ISO-8601.
    pub timestamp: Option<String>,
    /// `MESSAGE` or `COMPACTION`.
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub event_type: String,
    /// A message's type (`USER`, `ASSISTANT`, `SYSTEM`, `TOOL`); `""` otherwise.
    #[serde(deserialize_with = "nullable")]
    pub message_type: String,
    /// A message's text; `""` otherwise.
    #[serde(deserialize_with = "nullable")]
    pub text: String,
    /// The message, for a `MESSAGE`.
    pub message: Option<WireMessage>,
    /// A boundary's payload, text to JSON text.
    #[serde(deserialize_with = "nullable")]
    pub payload: StringMap,
    /// Labels, text to JSON text.
    #[serde(deserialize_with = "nullable")]
    pub metadata: StringMap,
    /// Whether the store wrote it itself.
    #[serde(deserialize_with = "nullable")]
    pub synthetic: bool,
}

/// A session's lock and head (Java `SessionLock`): an appender takes it, writes its events, and
/// completes the take with the new head.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Entry)]
#[entry(
    schema = "ai.badmonkey.agentspaces.springai.model.wire.SessionLock#v1",
    crate = "crate"
)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionLock {
    /// The session.
    #[serde(deserialize_with = "nullable")]
    pub session_id: String,
    /// The last event's seq.
    #[serde(deserialize_with = "nullable")]
    pub seq: i64,
    /// The last append's version.
    #[serde(deserialize_with = "nullable")]
    pub version: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{from_value, to_value};
    use crate::wire::cbor::Value;
    use crate::wire::cbor_map;

    #[test]
    fn schema_names_are_the_java_binary_names() {
        assert_eq!(
            ModelRequest::SCHEMA,
            format!("{JAVA_PACKAGE}.ModelRequest#v1")
        );
        assert_eq!(
            SessionLock::SCHEMA,
            format!("{JAVA_PACKAGE}.SessionLock#v1")
        );
    }

    #[test]
    fn missing_and_null_fields_read_as_their_defaults() {
        let part: WirePart = from_value(&cbor_map! { "text" => Value::Null }).expect("a part");
        assert_eq!(part.kind, WirePart::UNKNOWN);
        assert_eq!(part.text, "");
        let message: WireMessage =
            from_value(&cbor_map! { "role" => "user", "parts" => Value::Null }).expect("a message");
        assert!(message.parts.is_empty());
        assert_eq!(message.text, None);
    }

    #[test]
    fn assistant_parts_are_completed_for_java_readers() {
        let call = WireToolCall::function("c1", "trains", "{}");
        let message = WireMessage::assistant_with(
            "Take the ICE",
            vec![call.clone()],
            vec![WirePart::reasoning(
                "weighed it",
                Some(WirePayload::new("p", "signature", "s")),
            )],
        );
        let kinds: Vec<&str> = message.parts.iter().map(|p| p.kind.as_str()).collect();
        assert_eq!(kinds, ["reasoning", "text", "tool-call"]);
        assert_eq!(message.content(), "Take the ICE");
        let flat = WireMessage::assistant_with("plain", vec![], vec![]);
        assert!(flat.parts.is_empty());
        let back: WireMessage = from_value(&to_value(&message).expect("encode")).expect("decode");
        assert_eq!(back, message);
    }
}
