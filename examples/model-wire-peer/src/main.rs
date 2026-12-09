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

//! The Rust model-wire interop peer, which a cross-language test drives beside the Java,
//! Python, TypeScript, and Ruby peers.
//!
//! Started as `model-wire-peer <seed host:port> <founding>`, it joins the group founded by the
//! founding text through the seed (spaces `model-requests` and `conversations`, settle 100 ms),
//! serves the model `rust-thinker`, and prints one JSON object per line on standard output,
//! first `{"ready":true,"peer":"<peer id>","lang":"rust"}`.
//!
//! `rust-thinker` answers every request with `"rust answers: <the last user line>"`, one
//! reasoning part (`"rust weighed it"`, payload `{provider: "rust", kind: "signature", data:
//! "sig-rust"}`), usage (3, 5, 8), and finish `STOP`; streamed, in two chunks (`"rust answers: "`,
//! then the rest with the reasoning part, the second marked last).
//!
//! Each line on standard input is one JSON command, answered by one line:
//!
//! - `{"cmd":"chat","model":M,"text":T}` -> `{"chat":{"text","reasoning":[{"text","provider",
//!   "kind","data"}],"usage":[p,c,t],"servedBy"}}`
//! - `{"cmd":"stream","model":M,"text":T}` -> `{"stream":{"text","deltas":n,"reasoning":[...]}}`
//! - `{"cmd":"turn","session":S,"model":M,"text":T}` -> `{"turn":{"text","seqs":[...]}}`: the
//!   session's history and the line to the model, both appended
//! - `{"cmd":"read","session":S}` -> `{"read":{"messages":[{"role","text","reasoning":
//!   [{"provider","data"}]}]}}`
//! - `{"cmd":"quit"}` ends the process (so does the end of standard input).
//!
//! A failure answers `{"error":"<message>"}`.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use agentspaces::group::GroupSpec;
use agentspaces::models::{
    Answer, Delta, ModelClient, ModelServer, Reply, Served, StreamEnd, StreamEvent, WireMessage,
    WirePart, WirePayload, WireUsage,
};
use agentspaces::peer::{PeerConfig, default_dialers};
use agentspaces::sessions::Sessions;
use agentspaces::space::Fleet;
use agentspaces::wire::identity::Identity;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

const LANG: &str = "rust";
const SETTLE: Duration = Duration::from_millis(100);

fn say(value: Value) {
    println!("{value}");
}

fn reasoning_part() -> WirePart {
    WirePart::reasoning(
        format!("{LANG} weighed it"),
        Some(WirePayload::new(LANG, "signature", format!("sig-{LANG}"))),
    )
}

/// The peer's own model: the same answer whole or in two chunks.
fn thinker() -> Served {
    Served::new(|call| async move {
        Ok(
            Answer::text(format!("{LANG} answers: {}", call.last_user_text()))
                .with_part(reasoning_part())
                .with_usage(WireUsage::new(3, 5, 8)),
        )
    })
    .streaming(|call, deltas| async move {
        deltas.text(format!("{LANG} answers: ")).await;
        deltas
            .send(vec![
                Delta::Text(call.last_user_text()),
                Delta::part(reasoning_part()),
            ])
            .await;
        Ok(StreamEnd {
            usage: Some(WireUsage::new(3, 5, 8)),
            finish_reason: Some("STOP".to_owned()),
        })
    })
}

fn reasoning(reply: &Reply) -> Vec<Value> {
    reply
        .reasoning()
        .map(|part| {
            let payload = part.payload.clone().unwrap_or_default();
            json!({ "text": part.text, "provider": payload.provider, "kind": payload.kind,
                    "data": payload.data })
        })
        .collect()
}

fn text_arg<'a>(command: &'a Value, key: &str) -> Result<&'a str, String> {
    command
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the command needs \"{key}\""))
}

struct Peer {
    models: ModelClient,
    sessions: Sessions,
}

impl Peer {
    async fn chat(&self, command: &Value) -> Result<Value, String> {
        let model = text_arg(command, "model")?;
        let reply = self
            .models
            .ask(model, text_arg(command, "text")?)
            .await
            .map_err(|e| e.to_string())?;
        let usage = reply.usage.unwrap_or_default();
        Ok(json!({ "chat": {
            "text": reply.text(),
            "reasoning": reasoning(&reply),
            "usage": [usage.prompt_tokens, usage.completion_tokens, usage.total_tokens],
            "servedBy": reply.served_by,
        }}))
    }

    async fn stream(&self, command: &Value) -> Result<Value, String> {
        let model = text_arg(command, "model")?;
        let line = WireMessage::user(text_arg(command, "text")?);
        let mut stream = self
            .models
            .stream(model, &[line], None, &[])
            .await
            .map_err(|e| e.to_string())?;
        let mut deltas = 0;
        while let Some(event) = stream.next().await {
            match event.map_err(|e| e.to_string())? {
                StreamEvent::Text(_) => deltas += 1,
                StreamEvent::Restart { .. } => deltas = 0,
                StreamEvent::Done(reply) => {
                    return Ok(json!({ "stream": {
                        "text": reply.text(),
                        "deltas": deltas,
                        "reasoning": reasoning(&reply),
                    }}));
                }
                _ => {}
            }
        }
        Err("the stream ended without a reply".to_owned())
    }

    async fn turn(&self, command: &Value) -> Result<Value, String> {
        let session = text_arg(command, "session")?;
        let model = text_arg(command, "model")?;
        let line = WireMessage::user(text_arg(command, "text")?);
        let turn = self
            .sessions
            .turn(session, &self.models, model, &[line])
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({ "turn": { "text": turn.reply.text(), "seqs": turn.seqs } }))
    }

    async fn read(&self, command: &Value) -> Result<Value, String> {
        let session = text_arg(command, "session")?;
        let messages = self
            .sessions
            .messages(session)
            .await
            .map_err(|e| e.to_string())?;
        let messages: Vec<Value> = messages
            .iter()
            .map(|message| {
                let reasoning: Vec<Value> = message
                    .reasoning()
                    .map(|part| {
                        let payload = part.payload.clone().unwrap_or_default();
                        json!({ "provider": payload.provider, "data": payload.data })
                    })
                    .collect();
                json!({ "role": message.role, "text": message.content(), "reasoning": reasoning })
            })
            .collect();
        Ok(json!({ "read": { "messages": messages } }))
    }
}

async fn run(seed: &str, founding: &str) -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::generate()?;
    let mut config = PeerConfig::new(identity, GroupSpec::FoundingText(founding.to_owned()));
    config.seeds = vec![seed.parse()?];
    config.dialers = default_dialers();
    config.reconnect_interval = Duration::from_millis(500);
    let fleet = Fleet::join(config).await?;
    let requests = fleet
        .space(agentspaces::models::DEFAULT_SPACE)
        .with_settle(SETTLE);
    let conversations = fleet
        .space(agentspaces::sessions::DEFAULT_SPACE)
        .with_settle(SETTLE);
    requests.pull().await?;
    conversations.pull().await?;
    let peer_id = fleet.peer().peer_id().to_owned();
    let server = ModelServer::builder_over(requests.clone(), peer_id.clone())
        .model(format!("{LANG}-thinker"), thinker())
        .start()?;
    let peer = Peer {
        models: ModelClient::over(requests, peer_id.clone()),
        sessions: Sessions::over(conversations).with_agent(format!("{LANG}-peer")),
    };
    say(json!({ "ready": true, "peer": peer_id, "lang": LANG }));

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let command: Value = match serde_json::from_str(&line) {
            Ok(command) => command,
            Err(error) => {
                say(json!({ "error": format!("not a JSON command: {error}") }));
                continue;
            }
        };
        let answer = match command.get("cmd").and_then(Value::as_str) {
            Some("quit") => break,
            Some("chat") => peer.chat(&command).await,
            Some("stream") => peer.stream(&command).await,
            Some("turn") => peer.turn(&command).await,
            Some("read") => peer.read(&command).await,
            Some(other) => Err(format!("unknown command {other:?}")),
            None => Err("the command needs \"cmd\"".to_owned()),
        };
        say(answer.unwrap_or_else(|error| json!({ "error": error })));
    }
    server.stop(Duration::from_secs(2)).await;
    fleet.close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [seed, founding] = args.as_slice() else {
        eprintln!("usage: model-wire-peer <seed host:port> <founding>");
        return ExitCode::from(2);
    };
    match run(seed, founding).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("model-wire-peer: {error}");
            say(json!({ "error": error.to_string() }));
            ExitCode::FAILURE
        }
    }
}
