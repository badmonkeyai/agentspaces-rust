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

//! The model client: a call, a stream, and a cancel.

use std::collections::BTreeMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use agentspaces_wire::cbor::Map;
use agentspaces_wire::filters::Matcher;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use super::records::{
    ModelCancel, ModelChunk, ModelRequest, ModelResponse, WireMessage, WireOptions, WirePart,
    WireToolCall, WireToolDefinition,
};
use super::{DEFAULT_SPACE, ModelError, Reply, random_id};
use crate::peer::PeerError;
use crate::space::{EntryView, EventKind, Fleet, Lease, Space, SpaceEvents, Template};

/// How often a waiting call looks at what the space holds, beside its watch (the Java clients'
/// read-through).
const POLL: Duration = Duration::from_millis(250);

/// Every how many polls the read-through also pulls the space, in case a rumor was lost.
const PULL_EVERY: u32 = 8;

/// The default time a call or a stream waits for its answer.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// The lease of a [`ModelCancel`].
const CANCEL_LEASE: Duration = Duration::from_secs(60);

/// The hold of the take that retires an answered response.
const RETIRE_LEASE: Duration = Duration::from_secs(30);

/// Which servers' answers a caller accepts: a function of the writer's AgentID (the issuer of
/// the response or chunk) and the model it answers for.
///
/// The default, [`Trust::any_member`], accepts any member of the group, as the Java development
/// profile's `Authorizer` does: an entry folds only when a member signed it, and an issuer the
/// peer knows to be revoked is refused whatever the function says.
#[derive(Clone)]
pub struct Trust(Arc<TrustFn>);

/// The function behind a [`Trust`].
type TrustFn = dyn Fn(&str, &str) -> bool + Send + Sync;

impl Trust {
    /// Any member of the group.
    pub fn any_member() -> Trust {
        Trust(Arc::new(|_, _| true))
    }

    /// The servers `accept(issuer, model)` names.
    pub fn new(accept: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> Trust {
        Trust(Arc::new(accept))
    }

    /// Whether `issuer` may answer for `model`.
    pub fn accepts(&self, issuer: &str, model: &str) -> bool {
        (self.0)(issuer, model)
    }
}

impl Default for Trust {
    fn default() -> Trust {
        Trust::any_member()
    }
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Trust(..)")
    }
}

/// Calls the fleet's models: each call is a [`ModelRequest`] in the model space that a
/// [`ModelServer`](super::ModelServer) (Rust, Spring AI, LangChain4j, ...) serving the model takes
/// and answers. The caller needs no provider key; a server that dies mid-call lets its take lapse
/// and another serves the request. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ModelClient {
    space: Space,
    requester: String,
    model: String,
    timeout: Duration,
    trust: Trust,
}

impl ModelClient {
    /// A client over the fleet's `model-requests` space, requesting as this peer.
    pub fn new(fleet: &Fleet) -> ModelClient {
        let requester = fleet.peer().peer_id().to_owned();
        ModelClient::over(fleet.space(DEFAULT_SPACE), requester)
    }

    /// A client over `space`, requesting as `requester` (attribution only).
    pub fn over(space: Space, requester: impl Into<String>) -> ModelClient {
        ModelClient {
            space,
            requester: requester.into(),
            model: String::new(),
            timeout: DEFAULT_TIMEOUT,
            trust: Trust::any_member(),
        }
    }

    /// This client with a default model, asked for when a call names none (`""`, the default,
    /// leaves it to the server).
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> ModelClient {
        self.model = model.into();
        self
    }

    /// This client waiting `timeout` for each answer ([`DEFAULT_TIMEOUT`] otherwise).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> ModelClient {
        self.timeout = timeout;
        self
    }

    /// This client accepting answers only from the servers `trust` names.
    #[must_use]
    pub fn with_trust(mut self, trust: Trust) -> ModelClient {
        self.trust = trust;
        self
    }

    /// The space requests go to.
    pub fn space(&self) -> &Space {
        &self.space
    }

    /// The requester written on each request.
    pub fn requester(&self) -> &str {
        &self.requester
    }

    /// Calls `model` (the client's default when empty) with `messages`, `options`, and the
    /// `tools` the caller offers, and answers the reply. The request is written with a lease of
    /// the timeout and 30 s; the first response a trusted server writes is taken (a watch, backed
    /// by a read of the space every 250 ms) and then retired with a take. The model's tool calls
    /// come back in the reply for the caller to run.
    ///
    /// # Errors
    ///
    /// [`ModelError::NoAnswer`] when no trusted server answers in time, [`ModelError::Server`]
    /// when the server answers with an error, and the space's errors.
    pub async fn chat(
        &self,
        model: &str,
        messages: &[WireMessage],
        options: Option<WireOptions>,
        tools: &[WireToolDefinition],
    ) -> Result<Reply, ModelError> {
        let request = self.request(model, messages, options, tools, false);
        let template = responses(&request.request_id);
        let mut events = self.space.watch(&template).await?;
        self.space
            .write(&request, self.request_lease()?, Map::new())
            .await?;
        let found = self.await_response(&mut events, &template).await;
        drop(events);
        let response = found?.ok_or_else(|| ModelError::NoAnswer {
            request_id: request.request_id.clone(),
            model: request.model.clone(),
            timeout: self.timeout,
        })?;
        retire(self.space.clone(), template, Duration::ZERO);
        if let Some(error) = response.error {
            return Err(ModelError::Server {
                served_by: response.served_by,
                error,
            });
        }
        Ok(Reply::from_response(&response))
    }

    /// [`ModelClient::chat`] with one user line and no options or tools.
    ///
    /// # Errors
    ///
    /// As [`ModelClient::chat`].
    pub async fn ask(&self, model: &str, text: &str) -> Result<Reply, ModelError> {
        self.chat(model, &[WireMessage::user(text)], None, &[])
            .await
    }

    /// Streams `model`'s answer: the request is written with `stream: true`, and the
    /// [`ModelStream`] answered delivers the server's text and reasoning deltas in order
    /// ([`StreamEvent`]), a [`StreamEvent::Restart`] when another server took the request after
    /// the first died (the new attempt then follows from its start), and the whole reply last.
    /// [`ModelStream::cancel`], dropping the stream, or the timeout writes a [`ModelCancel`], and
    /// the server stops.
    ///
    /// # Errors
    ///
    /// The space's errors, when the stream cannot be set up; later failures arrive on the stream.
    pub async fn stream(
        &self,
        model: &str,
        messages: &[WireMessage],
        options: Option<WireOptions>,
        tools: &[WireToolDefinition],
    ) -> Result<ModelStream, ModelError> {
        let request = self.request(model, messages, options, tools, true);
        let template = chunks(&request.request_id);
        let events = self.space.watch(&template).await?;
        let lease = self.request_lease()?;
        self.space.write(&request, lease, Map::new()).await?;
        let (sender, receiver) = mpsc::channel(256);
        let (cancel, cancelled) = oneshot::channel();
        let request_id = request.request_id.clone();
        let driver = tokio::spawn(drive(self.clone(), request, events, sender, cancelled));
        Ok(ModelStream {
            request_id,
            receiver,
            cancel: Some(cancel),
            driver: Some(driver),
        })
    }

    fn request(
        &self,
        model: &str,
        messages: &[WireMessage],
        options: Option<WireOptions>,
        tools: &[WireToolDefinition],
        stream: bool,
    ) -> ModelRequest {
        let model = if model.is_empty() { &self.model } else { model };
        ModelRequest {
            request_id: random_id(),
            model: model.to_owned(),
            messages: messages.to_vec(),
            options,
            tools: tools.to_vec(),
            stream,
            requester: self.requester.clone(),
            run: String::new(),
        }
    }

    fn request_lease(&self) -> Result<Lease, ModelError> {
        Ok(Lease::try_from(
            self.timeout.saturating_add(Duration::from_secs(30)),
        )?)
    }

    /// Whether a trusted, unrevoked issuer wrote `view`.
    async fn trusted(&self, view: &EntryView, model: &str) -> bool {
        self.trust.accepts(view.issuer(), model)
            && !self.space.peer().is_revoked(view.issuer()).await
    }

    async fn accept_response(&self, view: &EntryView) -> Option<ModelResponse> {
        let response = view.decode::<ModelResponse>().ok()?;
        self.trusted(view, &response.model)
            .await
            .then_some(response)
    }

    async fn accept_chunk(&self, view: &EntryView, model: &str) -> Option<ModelChunk> {
        let chunk = view.decode::<ModelChunk>().ok()?;
        self.trusted(view, model).await.then_some(chunk)
    }

    /// The first trusted response, waiting up to the timeout.
    async fn await_response(
        &self,
        events: &mut SpaceEvents,
        template: &Template,
    ) -> Result<Option<ModelResponse>, ModelError> {
        let deadline = Instant::now() + self.timeout;
        let mut poll = tokio::time::interval_at(Instant::now() + POLL, POLL);
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut polls = 0u32;
        loop {
            tokio::select! {
                biased;
                event = events.next() => {
                    let Some(event) = event else {
                        return Err(ModelError::Space(PeerError::Closed.into()));
                    };
                    if event.kind == EventKind::Written
                        && let Some(response) = self.accept_response(&event.entry).await
                    {
                        return Ok(Some(response));
                    }
                }
                _ = poll.tick() => {
                    polls = polls.wrapping_add(1);
                    if polls.is_multiple_of(PULL_EVERY) {
                        let _ = self.space.pull().await;
                    }
                    for view in self.space.read_all(template, 16).await? {
                        if let Some(response) = self.accept_response(&view).await {
                            return Ok(Some(response));
                        }
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Ok(None),
            }
        }
    }

    async fn write_cancel(&self, request_id: &str) {
        let cancel = ModelCancel {
            request_id: request_id.to_owned(),
            requester: self.requester.clone(),
        };
        if let Ok(lease) = Lease::try_from(CANCEL_LEASE) {
            let _ = self.space.write(&cancel, lease, Map::new()).await;
        }
    }
}

fn responses(request_id: &str) -> Template {
    Template::of::<ModelResponse>().where_("requestId", Matcher::Eq(request_id.into()))
}

fn chunks(request_id: &str) -> Template {
    Template::of::<ModelChunk>().where_("requestId", Matcher::Eq(request_id.into()))
}

/// Takes the answered response off the space after `delay`, in the background: the caller has
/// it and nobody else needs it. Best effort; its own lease collects it otherwise.
fn retire(space: Space, template: Template, delay: Duration) {
    tokio::spawn(async move {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let Ok(lease) = Lease::try_from(RETIRE_LEASE) else {
            return;
        };
        if let Ok(Some(taken)) = space.take(&template, lease, Duration::ZERO).await {
            let _ = taken
                .complete(None, Lease::DEFAULT_RESULT, Map::new())
                .await;
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Streams

/// What a stream delivers, in order.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum StreamEvent {
    /// A text delta.
    Text(String),
    /// A reasoning part: a delta (`partial=true`, [`WirePart::is_partial`]) or a whole part with
    /// its provider payload.
    Reasoning(Box<WirePart>),
    /// The server died and another took the request: what was delivered of attempt `from` is
    /// void, and attempt `to` follows from its start.
    Restart {
        /// The attempt that died.
        from: i32,
        /// The attempt now streaming.
        to: i32,
    },
    /// The stream ended; the whole reply, its reasoning parts joined from the deltas.
    Done(Box<Reply>),
}

/// A streamed answer ([`ModelClient::stream`]). Read it with [`ModelStream::next`] (or as a
/// [`futures_core::Stream`]); it ends after [`StreamEvent::Done`] or an error. Dropping it before
/// the end cancels the stream.
#[derive(Debug)]
pub struct ModelStream {
    request_id: String,
    receiver: mpsc::Receiver<Result<StreamEvent, ModelError>>,
    cancel: Option<oneshot::Sender<()>>,
    driver: Option<JoinHandle<()>>,
}

impl ModelStream {
    /// The request streamed.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The next event; `None` once the stream has ended.
    pub async fn next(&mut self) -> Option<Result<StreamEvent, ModelError>> {
        self.receiver.recv().await
    }

    /// Cancels the stream: writes a [`ModelCancel`] (unless the stream already ended) and
    /// answers once it is written. The server stops and still completes the request with what
    /// it had.
    pub async fn cancel(mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        self.receiver.close();
        if let Some(driver) = self.driver.take() {
            let _ = driver.await;
        }
    }

    /// Reads the stream to its end and answers the reply.
    ///
    /// # Errors
    ///
    /// The stream's error, when it fails.
    pub async fn reply(mut self) -> Result<Reply, ModelError> {
        while let Some(event) = self.next().await {
            if let StreamEvent::Done(reply) = event? {
                return Ok(*reply);
            }
        }
        Err(ModelError::Space(PeerError::Closed.into()))
    }
}

impl futures_core::Stream for ModelStream {
    type Item = Result<StreamEvent, ModelError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_recv(cx)
    }
}

/// What woke the stream's driver.
enum Step {
    Cancel,
    Timeout,
    Closed,
    Views(Vec<EntryView>),
}

/// Drives one stream: chunks from the watch and the read-through into the assembly, the
/// assembly's events to the caller, and a cancel on the caller's word, its going away, or the
/// timeout.
async fn drive(
    client: ModelClient,
    request: ModelRequest,
    mut events: SpaceEvents,
    sender: mpsc::Sender<Result<StreamEvent, ModelError>>,
    mut cancelled: oneshot::Receiver<()>,
) {
    let id = request.request_id.clone();
    let template = chunks(&id);
    let mut assembly = Assembly::new(&id, &request.model);
    let deadline = Instant::now() + client.timeout;
    let mut poll = tokio::time::interval_at(Instant::now() + POLL, POLL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut polls = 0u32;
    loop {
        let step = tokio::select! {
            biased;
            // The caller's cancel, or the caller gone (its sender dropped).
            _ = &mut cancelled => Step::Cancel,
            event = events.next() => match event {
                None => Step::Closed,
                Some(event) if event.kind == EventKind::Written => Step::Views(vec![event.entry]),
                Some(_) => continue,
            },
            _ = poll.tick() => {
                polls = polls.wrapping_add(1);
                if polls.is_multiple_of(PULL_EVERY) {
                    let _ = client.space.pull().await;
                }
                Step::Views(client.space.read_all(&template, 1000).await.unwrap_or_default())
            }
            () = tokio::time::sleep_until(deadline) => Step::Timeout,
        };
        match step {
            Step::Cancel => {
                client.write_cancel(&id).await;
                let _ = sender
                    .send(Err(ModelError::Cancelled { request_id: id }))
                    .await;
                return;
            }
            Step::Timeout => {
                client.write_cancel(&id).await;
                let _ = sender
                    .send(Err(ModelError::StreamTimeout {
                        request_id: id,
                        timeout: client.timeout,
                    }))
                    .await;
                return;
            }
            Step::Closed => {
                let _ = sender
                    .send(Err(ModelError::Space(PeerError::Closed.into())))
                    .await;
                return;
            }
            Step::Views(views) => {
                for view in views {
                    let Some(chunk) = client.accept_chunk(&view, &request.model).await else {
                        continue;
                    };
                    for event in assembly.accept(chunk) {
                        if sender.send(event).await.is_err() {
                            // Nobody reads the stream any more: stop the server.
                            client.write_cancel(&id).await;
                            return;
                        }
                    }
                    if assembly.done {
                        retire(client.space.clone(), responses(&id), Duration::from_secs(1));
                        return;
                    }
                }
            }
        }
    }
}

/// One stream's chunks, which gossip may deliver late, twice, or out of order, turned into one
/// ordered stream (the Java `ModelStreamAssembler`): the current attempt's chunks in `seq`
/// order, duplicates dropped, a gap waiting for its chunk, and a higher attempt starting over
/// (silently when nothing was delivered yet). It also gathers the reply.
#[derive(Debug)]
pub(crate) struct Assembly {
    request_id: String,
    model: String,
    attempt: i32,
    next_seq: i32,
    pending: BTreeMap<i32, ModelChunk>,
    pub(crate) done: bool,
    text: String,
    calls: Vec<WireToolCall>,
    thinking: String,
    reasoning: Vec<WirePart>,
    served_by: String,
}

impl Assembly {
    pub(crate) fn new(request_id: &str, model: &str) -> Assembly {
        Assembly {
            request_id: request_id.to_owned(),
            model: model.to_owned(),
            attempt: 0,
            next_seq: 0,
            pending: BTreeMap::new(),
            done: false,
            text: String::new(),
            calls: Vec::new(),
            thinking: String::new(),
            reasoning: Vec::new(),
            served_by: String::new(),
        }
    }

    /// Accepts one chunk; answers the events it releases.
    pub(crate) fn accept(&mut self, chunk: ModelChunk) -> Vec<Result<StreamEvent, ModelError>> {
        let mut out = Vec::new();
        if self.done || chunk.request_id != self.request_id || chunk.attempt < self.attempt {
            return out;
        }
        if chunk.attempt > self.attempt {
            if self.attempt != 0 && self.next_seq > 0 {
                out.push(Ok(StreamEvent::Restart {
                    from: self.attempt,
                    to: chunk.attempt,
                }));
            }
            self.attempt = chunk.attempt;
            self.next_seq = 0;
            self.pending.clear();
            self.text.clear();
            self.calls.clear();
            self.thinking.clear();
            self.reasoning.clear();
        }
        if chunk.seq < self.next_seq {
            return out;
        }
        self.pending.entry(chunk.seq).or_insert(chunk);
        while !self.done {
            let Some(next) = self.pending.remove(&self.next_seq) else {
                break;
            };
            self.next_seq += 1;
            self.emit(&next, &mut out);
            if next.last {
                self.done = true;
                out.push(match next.error.clone() {
                    Some(error) => Err(ModelError::Server {
                        served_by: next.served_by.clone(),
                        error,
                    }),
                    None => Ok(StreamEvent::Done(Box::new(self.reply(&next)))),
                });
            }
        }
        out
    }

    fn emit(&mut self, chunk: &ModelChunk, out: &mut Vec<Result<StreamEvent, ModelError>>) {
        if !chunk.served_by.is_empty() {
            self.served_by.clone_from(&chunk.served_by);
        }
        for delta in &chunk.deltas {
            let Some(output) = &delta.output else {
                continue;
            };
            if let Some(text) = output.text.as_deref().filter(|t| !t.is_empty()) {
                self.text.push_str(text);
                out.push(Ok(StreamEvent::Text(text.to_owned())));
            }
            self.calls.extend(output.tool_calls.iter().cloned());
            for part in output.parts.iter().filter(|p| p.is_reasoning()) {
                if part.is_partial() {
                    if part.text.is_empty() {
                        continue;
                    }
                    self.thinking.push_str(&part.text);
                } else {
                    self.reasoning.push(part.clone());
                }
                out.push(Ok(StreamEvent::Reasoning(Box::new(part.clone()))));
            }
        }
    }

    /// The whole reply at the last chunk: the text, the calls, and the reasoning (the whole
    /// parts, their text from the deltas when they carry none, or the deltas as one part).
    fn reply(&self, last: &ModelChunk) -> Reply {
        let parts: Vec<WirePart> = if self.reasoning.is_empty() {
            if self.thinking.is_empty() {
                Vec::new()
            } else {
                vec![WirePart::reasoning(self.thinking.clone(), None)]
            }
        } else {
            self.reasoning
                .iter()
                .map(|whole| {
                    let mut whole = whole.clone();
                    if whole.text.is_empty() && !self.thinking.is_empty() {
                        whole.text.clone_from(&self.thinking);
                    }
                    whole
                })
                .collect()
        };
        let finish = last
            .deltas
            .iter()
            .rev()
            .find_map(|d| d.finish_reason.clone())
            .unwrap_or_else(|| "STOP".to_owned());
        Reply {
            message: WireMessage::assistant_with(self.text.clone(), self.calls.clone(), parts),
            finish_reason: Some(finish),
            model: self.model.clone(),
            served_by: self.served_by.clone(),
            attempt: self.attempt,
            usage: last.usage,
            request_id: self.request_id.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::records::{WireGeneration, WirePayload, WireUsage};

    fn text_chunk(attempt: i32, seq: i32, text: &str, last: bool) -> ModelChunk {
        ModelChunk {
            request_id: "r".into(),
            attempt,
            seq,
            deltas: vec![WireGeneration {
                output: Some(WireMessage::assistant(text)),
                finish_reason: None,
            }],
            last,
            usage: last.then(|| WireUsage::new(1, 2, 3)),
            served_by: format!("server-{attempt}"),
            ..ModelChunk::default()
        }
    }

    fn texts(events: &[Result<StreamEvent, ModelError>]) -> Vec<String> {
        events
            .iter()
            .map(|e| match e {
                Ok(StreamEvent::Text(t)) => t.clone(),
                Ok(StreamEvent::Restart { from, to }) => format!("restart {from}->{to}"),
                Ok(StreamEvent::Done(reply)) => format!("done {}", reply.text()),
                Ok(StreamEvent::Reasoning(p)) => format!("reasoning {}", p.text),
                Err(error) => format!("error {error}"),
            })
            .collect()
    }

    #[test]
    fn chunks_are_delivered_in_order_once() {
        let mut assembly = Assembly::new("r", "m");
        assert!(assembly.accept(text_chunk(1, 1, "lo", false)).is_empty());
        let out = assembly.accept(text_chunk(1, 0, "hel", false));
        assert_eq!(texts(&out), ["hel", "lo"]);
        assert!(assembly.accept(text_chunk(1, 0, "hel", false)).is_empty());
        let mut other = text_chunk(1, 2, "x", false);
        other.request_id = "another".into();
        assert!(assembly.accept(other).is_empty());
        let out = assembly.accept(text_chunk(1, 2, "!", true));
        assert_eq!(texts(&out), ["!", "done hello!"]);
        assert!(assembly.done);
        assert!(assembly.accept(text_chunk(2, 0, "late", true)).is_empty());
    }

    #[test]
    fn a_higher_attempt_starts_over() {
        let mut assembly = Assembly::new("r", "m");
        // A higher attempt before anything was delivered switches silently.
        assert!(assembly.accept(text_chunk(1, 1, "lost", false)).is_empty());
        assert_eq!(
            texts(&assembly.accept(text_chunk(2, 0, "par", false))),
            ["par"]
        );
        let out = assembly.accept(text_chunk(3, 0, "whole", false));
        assert_eq!(texts(&out), ["restart 2->3", "whole"]);
        assert!(assembly.accept(text_chunk(2, 1, "tial", true)).is_empty());
        let out = assembly.accept(text_chunk(3, 1, " answer", true));
        assert_eq!(texts(&out), [" answer", "done whole answer"]);
        let Some(Ok(StreamEvent::Done(reply))) = out.last() else {
            panic!("a reply");
        };
        assert_eq!(reply.attempt, 3);
        assert_eq!(reply.served_by, "server-3");
        assert_eq!(reply.usage, Some(WireUsage::new(1, 2, 3)));
    }

    #[test]
    fn reasoning_deltas_and_whole_parts_make_the_reply_reasoning() {
        let mut assembly = Assembly::new("r", "m");
        let delta = |seq: i32, parts: Vec<WirePart>, last: bool| ModelChunk {
            request_id: "r".into(),
            attempt: 1,
            seq,
            deltas: vec![WireGeneration {
                output: Some(WireMessage {
                    role: "assistant".into(),
                    text: Some(String::new()),
                    parts,
                    ..WireMessage::default()
                }),
                finish_reason: last.then(|| "STOP".to_owned()),
            }],
            last,
            ..ModelChunk::default()
        };
        assembly.accept(delta(0, vec![WirePart::reasoning_delta("think ")], false));
        assembly.accept(delta(1, vec![WirePart::reasoning_delta("hard")], false));
        let signed = WirePart::reasoning("", Some(WirePayload::new("p", "signature", "sig")));
        let out = assembly.accept(delta(2, vec![signed], true));
        let Some(Ok(StreamEvent::Done(reply))) = out.last() else {
            panic!("a reply");
        };
        let reasoning: Vec<&WirePart> = reply.reasoning().collect();
        assert_eq!(reasoning.len(), 1);
        assert_eq!(reasoning[0].text, "think hard");
        assert_eq!(
            reasoning[0].payload.as_ref().map(|p| p.data.as_str()),
            Some("sig")
        );
    }

    #[test]
    fn an_error_on_the_last_chunk_fails_the_stream() {
        let mut assembly = Assembly::new("r", "m");
        let mut last = text_chunk(1, 0, "", true);
        last.error = Some("boom".into());
        let out = assembly.accept(last);
        assert!(
            matches!(out.last(), Some(Err(ModelError::Server { error, .. })) if error == "boom")
        );
    }
}
