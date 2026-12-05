// Copyright 2026 Bad Monkey, Inc.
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

//! The Rust peer of the Spring AI Agent disruption desk (agentspaces-springai
//! `examples/springai-agent-polyglot`). It serves the `coach` branch the desk's graph asks through
//! a fleet agent, and for each `call <trip> <text...>` line on stdin it calls the desk like any
//! card action, with no Spring AI Agent knowledge. It joins from the `ASPACE_*` variables and
//! prints one JSON line per event: `{"ready":true}`, `{"served":"<trip>"}` per coach option, and
//! `{"rebooking":{...}}` (or `{"error":...}`) per call. `quit` (or the end of stdin) ends it.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use agentspaces::Entry;
use agentspaces::agent::{HandlerError, Reply, TakeContext};
use agentspaces::remote::RemoteActions;
use agentspaces::space::{Fleet, Lease};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};

// The Java records' schema names: binary class name plus `#v1`.

#[derive(Debug, Clone, Serialize, Deserialize, Entry)]
#[entry(schema = "ai.badmonkey.agentspaces.examples.springai.desk.DeskFleet$TravelerMessage#v1")]
struct TravelerMessage {
    traveler: String,
    text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Entry)]
#[entry(schema = "ai.badmonkey.agentspaces.examples.springai.desk.DeskFleet$Disruption#v1")]
struct Disruption {
    trip: String,
    cause: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Entry)]
#[entry(schema = "ai.badmonkey.agentspaces.examples.springai.desk.DeskFleet$Option#v1")]
struct DeskOption {
    trip: String,
    carrier: String,
    price: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Entry)]
#[entry(schema = "ai.badmonkey.agentspaces.examples.springai.desk.DeskFleet$Rebooking#v1")]
struct Rebooking {
    trip: String,
    carrier: String,
    price: i32,
    status: String,
}

fn say(value: serde_json::Value) {
    println!("{value}");
}

async fn coach(disruption: Disruption, _ctx: TakeContext) -> Result<Reply, HandlerError> {
    say(serde_json::json!({ "served": disruption.trip }));
    Ok(DeskOption {
        trip: disruption.trip,
        carrier: "coach (Rust) X1".to_owned(),
        price: 88,
    }
    .into())
}

async fn call_desk(remote: &RemoteActions, traveler: String, text: String) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let action = loop {
        // Cards published before this peer joined come back on a pull, not only on their next refresh.
        let _ = remote.fleet().peer().pull_ads().await;
        if let Some(action) = remote
            .available()
            .await
            .into_iter()
            .find(|a| a.name() == "disruption-desk")
        {
            break action;
        }
        if tokio::time::Instant::now() > deadline {
            let seen: Vec<String> = remote.available().await.iter().map(|a| a.name()).collect();
            let cards = remote.fleet().peer().cards().await;
            let parsed = cards.iter().cloned().filter_map(agentspaces::agent::AgentCard::parse).count();
            say(serde_json::json!({ "error": "no card offers disruption-desk", "actions": seen,
                "cards": cards.len(), "parsed": parsed }));
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let message = TravelerMessage { traveler, text };
    match remote
        .invoke_typed::<TravelerMessage, Rebooking>(&action, &message, Duration::from_secs(120))
        .await
    {
        Ok(Some(found)) => {
            let rebooking = found.value();
            say(serde_json::json!({ "rebooking": {
                "trip": rebooking.trip, "carrier": rebooking.carrier,
                "price": rebooking.price, "status": rebooking.status } }));
        }
        Ok(None) => say(serde_json::json!({ "error": "no rebooking within the timeout" })),
        Err(error) => say(serde_json::json!({ "error": error.to_string() })),
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let fleet = Fleet::join_from_env().await?;
    let bound = fleet
        .agent("coach")
        .describe("Rebooks on a coach")
        .goal("rebook")
        // Its own space: a plain take claims every entry of its type in its space, so each branch has one.
        .take::<Disruption, _, _>("coach", Lease::parse("90s")?, coach)
        .action("coach")
        .produces::<DeskOption>()
        .bind()
        .await?;
    say(serde_json::json!({ "ready": true, "agent": bound.agent_id().to_string() }));
    let remote = RemoteActions::new(&fleet);
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["quit", ..] => break,
            ["call", trip, rest @ ..] if !rest.is_empty() => {
                call_desk(&remote, format!("rs-{trip}"), rest.join(" ")).await;
            }
            _ => {}
        }
    }
    bound.stop(Duration::from_secs(5)).await;
    fleet.close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("desk-peer: {error}");
            ExitCode::FAILURE
        }
    }
}
