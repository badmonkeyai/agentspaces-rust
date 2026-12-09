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

//! The fleet's session log: a conversation kept as [`SessionRecord`], [`SessionEventRecord`],
//! and [`SessionLock`] entries under the lock protocol of Spring AI's session repository and
//! LangChain4j's `SpaceSessionStore`, so a conversation moves between a Rust peer and a Spring or
//! LangChain4j worker (and the Python, TypeScript, Ruby, Groovy, and Clojure clients).
//!
//! - [`Sessions::append`] creates the session on its first append (its record and a lock at
//!   `seq` 0), takes the lock (waiting up to 10 s), writes one `MESSAGE` event per message with
//!   the next `seq` and one new `version` for the append, and completes the lock with the new
//!   head. Every entry is leased for the session's time left and a minute.
//! - [`Sessions::messages`] answers the active view: the messages after the newest `COMPACTION`
//!   boundary, with the events the boundary pins, summarises, or preserves before them.
//! - [`Sessions::turn`] sends the history and the new messages to a model and appends both.
//!
//! ```no_run
//! # async fn run(fleet: agentspaces::space::Fleet) -> Result<(), agentspaces::models::ModelError> {
//! use agentspaces::models::{ModelClient, WireMessage};
//! use agentspaces::sessions::Sessions;
//!
//! let sessions = Sessions::new(&fleet);
//! let models = ModelClient::new(&fleet);
//! let turn = sessions
//!     .turn("trip-42", &models, "thinker", &[WireMessage::user("Which way to Basel?")])
//!     .await?;
//! println!("{} (events {:?})", turn.reply.text(), turn.seqs);
//! for message in sessions.messages("trip-42").await? {
//!     println!("{}: {}", message.role, message.content());
//! }
//! # Ok(())
//! # }
//! ```

use std::time::Duration;

use agentspaces_wire::cbor::Map;
use agentspaces_wire::filters::Matcher;
use agentspaces_wire::time::{instant_iso, parse_instant_millis};

use crate::Entry;
use crate::models::{
    ModelClient, ModelError, Reply, SessionEventRecord, SessionLock, SessionRecord, WireMessage,
    random_id,
};
use crate::space::{Fleet, Lease, Space, Template};

/// The session log's space unless told otherwise, as in the Java stores.
pub const DEFAULT_SPACE: &str = "conversations";

/// A new session's time to live unless told otherwise.
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);

/// How long an append waits for the session's lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);

/// What each entry's lease adds to the session's time left.
const GRACE: Duration = Duration::from_secs(60);

/// The hold of a lock take, and of the takes that retire a deleted session's entries.
const HOLD: Duration = Duration::from_secs(30);

/// The most entries of one kind a read looks at.
const READ_LIMIT: usize = 100_000;

/// The boundary payload keys whose events the active view keeps, in order.
const KEPT: [&str; 3] = ["pinnedEventIds", "summaryEventIds", "preservedEventIds"];

/// One turn of a conversation ([`Sessions::turn`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Turn {
    /// The model's reply.
    pub reply: Reply,
    /// The seqs of the events appended: the new messages and the reply.
    pub seqs: Vec<i64>,
}

/// The session log over a space. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Sessions {
    space: Space,
    ttl: Duration,
    agent: Option<String>,
}

impl Sessions {
    /// The session log in the fleet's `conversations` space.
    pub fn new(fleet: &Fleet) -> Sessions {
        Sessions::over(fleet.space(DEFAULT_SPACE))
    }

    /// The session log in `space`.
    pub fn over(space: Space) -> Sessions {
        Sessions {
            space,
            ttl: DEFAULT_TTL,
            agent: None,
        }
    }

    /// This log creating sessions that live for `ttl` ([`DEFAULT_TTL`] otherwise).
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Sessions {
        self.ttl = ttl;
        self
    }

    /// This log labelling the sessions it creates with `agent` (`agentName`).
    #[must_use]
    pub fn with_agent(mut self, agent: impl Into<String>) -> Sessions {
        self.agent = Some(agent.into());
        self
    }

    /// The space the log is kept in.
    pub fn space(&self) -> &Space {
        &self.space
    }

    /// Appends `messages` in order under the session's lock, creating the session on its first
    /// append, and answers the seqs written (none for no messages).
    ///
    /// # Errors
    ///
    /// [`ModelError::SessionBusy`] when the lock is not free within [`LOCK_WAIT`], and the
    /// space's errors.
    pub async fn append(&self, id: &str, messages: &[WireMessage]) -> Result<Vec<i64>, ModelError> {
        if messages.is_empty() {
            return Ok(Vec::new());
        }
        let mut record = self.record(id).await?;
        if record.is_none() {
            record = Some(self.create(id).await?);
        }
        let lease = self.lease(record.as_ref())?;
        let lock = self
            .space
            .take_typed::<SessionLock>(
                &by_session::<SessionLock>(id),
                Lease::try_from(HOLD)?,
                LOCK_WAIT,
            )
            .await?
            .ok_or_else(|| ModelError::SessionBusy {
                session: id.to_owned(),
                wait: LOCK_WAIT,
            })?;
        let (taken, head) = lock.into_parts();
        let version = head.version + 1;
        let mut seq = head.seq;
        let mut seqs = Vec::with_capacity(messages.len());
        let mut failed = None;
        for message in messages {
            let event = SessionEventRecord {
                event_id: random_id(),
                session_id: id.to_owned(),
                seq: seq + 1,
                version,
                timestamp: Some(instant_iso(self.now_ms())),
                event_type: "MESSAGE".to_owned(),
                message_type: message.message_type().to_owned(),
                text: message.text.clone().unwrap_or_default(),
                message: Some(message.clone()),
                ..SessionEventRecord::default()
            };
            match self.space.write(&event, lease, Map::new()).await {
                Ok(_) => {
                    seq += 1;
                    seqs.push(seq);
                }
                Err(error) => {
                    failed = Some(error);
                    break;
                }
            }
        }
        // The lock goes back with the head written, whatever happened (the stores' `finally`).
        let head = SessionLock {
            session_id: id.to_owned(),
            seq,
            version: if seq == head.seq {
                head.version
            } else {
                version
            },
        };
        taken.complete_with(&head, lease, Map::new()).await?;
        match failed {
            Some(error) => Err(error.into()),
            None => Ok(seqs),
        }
    }

    /// The session's active view, as messages: every part kept.
    ///
    /// # Errors
    ///
    /// The space's errors.
    pub async fn messages(&self, id: &str) -> Result<Vec<WireMessage>, ModelError> {
        Ok(active_view(&self.events(id).await?)
            .into_iter()
            .filter_map(|event| event.message)
            .collect())
    }

    /// Every event of the session, in log order.
    ///
    /// # Errors
    ///
    /// The space's errors.
    pub async fn events(&self, id: &str) -> Result<Vec<SessionEventRecord>, ModelError> {
        let mut events: Vec<SessionEventRecord> = self
            .space
            .read_all_typed::<SessionEventRecord>(&by_session::<SessionEventRecord>(id), READ_LIMIT)
            .await?
            .into_iter()
            .map(|view| view.into_value())
            .collect();
        events.sort_by_key(|event| event.seq);
        Ok(events)
    }

    /// Whether the session has been written.
    ///
    /// # Errors
    ///
    /// The space's errors.
    pub async fn exists(&self, id: &str) -> Result<bool, ModelError> {
        Ok(self.record(id).await?.is_some())
    }

    /// Removes the session: its events, its record, and its lock.
    ///
    /// # Errors
    ///
    /// [`ModelError::SessionBusy`] when the lock is not free within [`LOCK_WAIT`], and the
    /// space's errors.
    pub async fn delete(&self, id: &str) -> Result<(), ModelError> {
        if self.record(id).await?.is_none() {
            return Ok(());
        }
        let hold = Lease::try_from(HOLD)?;
        let lock = self
            .space
            .take(&by_session::<SessionLock>(id), hold, LOCK_WAIT)
            .await?
            .ok_or_else(|| ModelError::SessionBusy {
                session: id.to_owned(),
                wait: LOCK_WAIT,
            })?;
        self.retire(&by_session::<SessionEventRecord>(id)).await?;
        self.retire(&by_session::<SessionRecord>(id)).await?;
        lock.complete(None, Lease::DEFAULT_RESULT, Map::new())
            .await?;
        Ok(())
    }

    /// Sends the session's history, then `added`, to `model`, and appends `added` and the reply
    /// as one turn.
    ///
    /// # Errors
    ///
    /// The errors of [`ModelClient::chat`] and [`Sessions::append`]; nothing is appended when the
    /// call fails.
    pub async fn turn(
        &self,
        id: &str,
        models: &ModelClient,
        model: &str,
        added: &[WireMessage],
    ) -> Result<Turn, ModelError> {
        let mut conversation = self.messages(id).await?;
        conversation.extend_from_slice(added);
        let reply = models.chat(model, &conversation, None, &[]).await?;
        let mut appended = added.to_vec();
        appended.push(reply.message.clone());
        let seqs = self.append(id, &appended).await?;
        Ok(Turn { reply, seqs })
    }

    // ------------------------------------------------------------------------- internals

    fn now_ms(&self) -> i64 {
        self.space.peer().clock().now_ms()
    }

    /// The session's record: the earliest created, when two appenders raced to create it.
    async fn record(&self, id: &str) -> Result<Option<SessionRecord>, ModelError> {
        let records = self
            .space
            .read_all_typed::<SessionRecord>(&by_session::<SessionRecord>(id), READ_LIMIT)
            .await?;
        Ok(records
            .into_iter()
            .map(|view| view.into_value())
            .min_by_key(|record| {
                record
                    .created_at
                    .as_deref()
                    .and_then(|at| parse_instant_millis(at).ok())
                    .unwrap_or(i64::MAX)
            }))
    }

    async fn create(&self, id: &str) -> Result<SessionRecord, ModelError> {
        let now = self.now_ms();
        let ttl = i64::try_from(self.ttl.as_millis()).unwrap_or(i64::MAX);
        let mut metadata = std::collections::BTreeMap::new();
        if let Some(agent) = &self.agent {
            metadata.insert(
                "agentName".to_owned(),
                serde_json::Value::String(agent.clone()).to_string(),
            );
        }
        let record = SessionRecord {
            session_id: id.to_owned(),
            created_at: Some(instant_iso(now)),
            expires_at: Some(instant_iso(now.saturating_add(ttl))),
            metadata,
        };
        let lease = self.lease(Some(&record))?;
        self.space.write(&record, lease, Map::new()).await?;
        let lock = SessionLock {
            session_id: id.to_owned(),
            seq: 0,
            version: 0,
        };
        self.space.write(&lock, lease, Map::new()).await?;
        Ok(record)
    }

    /// The lease of the session's entries: its time left and a minute (its TTL without a
    /// record).
    fn lease(&self, record: Option<&SessionRecord>) -> Result<Lease, ModelError> {
        let expires = record
            .and_then(|r| r.expires_at.as_deref())
            .and_then(|at| parse_instant_millis(at).ok());
        let millis = match expires {
            Some(expires) => {
                let left = expires.saturating_sub(self.now_ms()).max(0);
                left.saturating_add(i64::try_from(GRACE.as_millis()).unwrap_or(60_000))
            }
            None => i64::try_from(self.ttl.as_millis()).unwrap_or(i64::MAX),
        };
        Ok(Lease::from_millis(millis)?)
    }

    /// Takes and completes every entry `template` matches.
    async fn retire(&self, template: &Template) -> Result<(), ModelError> {
        let hold = Lease::try_from(HOLD)?;
        while let Some(taken) = self.space.take(template, hold, Duration::ZERO).await? {
            taken
                .complete(None, Lease::DEFAULT_RESULT, Map::new())
                .await?;
        }
        Ok(())
    }
}

fn by_session<T: Entry>(id: &str) -> Template {
    Template::of::<T>().where_("sessionId", Matcher::Eq(id.into()))
}

/// The ids a boundary payload names: a JSON array of strings; empty when absent or malformed.
fn ids(json: Option<&String>) -> Vec<String> {
    json.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
}

/// The active view of a log in seq order, as the Java stores read it: after the newest
/// `COMPACTION` boundary, preceded by the events the boundary pins, summarises, and preserves
/// (each once, in that order), keeping `MESSAGE` events with a message only.
pub fn active_view(log: &[SessionEventRecord]) -> Vec<SessionEventRecord> {
    let boundary = log.iter().rposition(|e| e.event_type == "COMPACTION");
    let view: Vec<&SessionEventRecord> = match boundary {
        None => log.iter().collect(),
        Some(boundary) => {
            let mut placed = std::collections::HashSet::new();
            let mut view = Vec::new();
            let payload = &log[boundary].payload;
            for key in KEPT {
                for event_id in ids(payload.get(key)) {
                    if let Some(event) = log.iter().find(|e| e.event_id == event_id)
                        && placed.insert(event_id)
                    {
                        view.push(event);
                    }
                }
            }
            for event in &log[boundary + 1..] {
                if placed.insert(event.event_id.clone()) {
                    view.push(event);
                }
            }
            view
        }
    };
    view.into_iter()
        .filter(|e| e.event_type == "MESSAGE" && e.message.is_some())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(event_id: &str, seq: i64, text: &str) -> SessionEventRecord {
        let message = WireMessage::user(text);
        SessionEventRecord {
            event_id: event_id.into(),
            session_id: "s".into(),
            seq,
            event_type: "MESSAGE".into(),
            message_type: message.message_type().into(),
            text: text.into(),
            message: Some(message),
            ..SessionEventRecord::default()
        }
    }

    fn boundary(
        event_id: &str,
        seq: i64,
        pinned: &[&str],
        preserved: &[&str],
    ) -> SessionEventRecord {
        let json = |ids: &[&str]| serde_json::to_string(ids).expect("json");
        SessionEventRecord {
            event_id: event_id.into(),
            session_id: "s".into(),
            seq,
            event_type: "COMPACTION".into(),
            payload: [
                ("pinnedEventIds".to_owned(), json(pinned)),
                ("summaryEventIds".to_owned(), "not json".to_owned()),
                ("preservedEventIds".to_owned(), json(preserved)),
            ]
            .into_iter()
            .collect(),
            ..SessionEventRecord::default()
        }
    }

    fn texts(view: &[SessionEventRecord]) -> Vec<&str> {
        view.iter().map(|e| e.text.as_str()).collect()
    }

    #[test]
    fn with_no_boundary_the_view_is_every_message() {
        let log = [message("a", 1, "one"), message("b", 2, "two")];
        assert_eq!(texts(&active_view(&log)), ["one", "two"]);
    }

    #[test]
    fn the_newest_boundary_keeps_what_it_names_then_what_follows() {
        let log = [
            message("a", 1, "one"),
            message("b", 2, "two"),
            boundary("x", 3, &["a"], &[]),
            message("c", 4, "three"),
            message("d", 5, "four"),
            boundary("y", 6, &["b", "missing"], &["d", "b"]),
            message("e", 7, "five"),
        ];
        assert_eq!(texts(&active_view(&log)), ["two", "four", "five"]);
    }
}
