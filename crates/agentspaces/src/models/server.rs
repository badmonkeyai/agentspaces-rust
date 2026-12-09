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

//! The model server: serves named models with the host's functions.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentspaces_wire::cbor::{Map, Value};
use agentspaces_wire::filters::Matcher;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use super::records::{
    ModelAttempt, ModelCancel, ModelChunk, ModelRequest, ModelResponse, WireGeneration,
    WireMessage, WireOptions, WirePart, WireToolCall, WireToolDefinition, WireUsage,
};
use super::{DEFAULT_SPACE, ModelError};
use crate::peer::PeerError;
use crate::space::{EventKind, Fleet, Lease, Space, SpaceError, Taken, Template};

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;
type CallFn = Arc<dyn Fn(ModelCall) -> BoxFuture<Result<Answer, String>> + Send + Sync>;
type StreamFn =
    Arc<dyn Fn(ModelCall, Deltas) -> BoxFuture<Result<StreamEnd, String>> + Send + Sync>;

/// The lease of a [`ModelAttempt`] (the Java servers' 10 minutes).
const ATTEMPT_LEASE: Duration = Duration::from_secs(600);

/// One call a served model answers: the request, as the host's function sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCall {
    /// The request's id.
    pub request_id: String,
    /// The model asked for (the server's first model when the request named none).
    pub model: String,
    /// The conversation, every part kept.
    pub messages: Vec<WireMessage>,
    /// The caller's options.
    pub options: Option<WireOptions>,
    /// The tools the caller offers; the model may ask for them, the server never runs them.
    pub tools: Vec<WireToolDefinition>,
    /// The caller.
    pub requester: String,
    /// This serving attempt (1 unless a server died before).
    pub attempt: i32,
}

impl ModelCall {
    /// The text of the last user message, `""` when there is none.
    pub fn last_user_text(&self) -> String {
        self.messages
            .iter()
            .rev()
            .find(|m| m.role == "user")
            .map(WireMessage::content)
            .unwrap_or_default()
    }
}

/// A served model's whole answer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    /// The text.
    pub text: String,
    /// The tool calls the model asks the caller to run.
    pub tool_calls: Vec<WireToolCall>,
    /// Parts beside the text: reasoning, with the provider's payload.
    pub parts: Vec<WirePart>,
    /// Token counts.
    pub usage: Option<WireUsage>,
    /// Why the model stopped; `STOP` (or `TOOL_CALLS` with calls) when `None`.
    pub finish_reason: Option<String>,
}

impl Answer {
    /// An answer of text.
    pub fn text(text: impl Into<String>) -> Answer {
        Answer {
            text: text.into(),
            ..Answer::default()
        }
    }

    /// This answer with one more part (a reasoning part, say).
    #[must_use]
    pub fn with_part(mut self, part: WirePart) -> Answer {
        self.parts.push(part);
        self
    }

    /// This answer with usage.
    #[must_use]
    pub fn with_usage(mut self, usage: WireUsage) -> Answer {
        self.usage = Some(usage);
        self
    }

    /// The answer as one message ([`WireMessage::assistant_with`]).
    pub fn message(&self) -> WireMessage {
        WireMessage::assistant_with(
            self.text.clone(),
            self.tool_calls.clone(),
            self.parts.clone(),
        )
    }

    fn finish(&self) -> String {
        finish_reason(self.finish_reason.as_deref(), !self.tool_calls.is_empty())
    }

    /// The answer as the deltas of one chunk.
    fn deltas(&self) -> Vec<Delta> {
        let mut deltas = Vec::new();
        if !self.text.is_empty() {
            deltas.push(Delta::Text(self.text.clone()));
        }
        deltas.extend(
            self.parts
                .iter()
                .filter(|p| p.kind != WirePart::TEXT && p.kind != WirePart::TOOL_CALL)
                .cloned()
                .map(Delta::part),
        );
        deltas.extend(self.tool_calls.iter().cloned().map(Delta::ToolCall));
        deltas
    }
}

fn finish_reason(given: Option<&str>, calls: bool) -> String {
    match given {
        Some(reason) => reason.to_owned(),
        None if calls => "TOOL_CALLS".to_owned(),
        None => "STOP".to_owned(),
    }
}

/// One delta of a streamed answer: one generation of a chunk.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Delta {
    /// Text.
    Text(String),
    /// A piece of the model's thinking: a reasoning part with `partial=true`.
    Thinking(String),
    /// A whole part (a reasoning part with its provider payload, say); [`Delta::part`] boxes one.
    Part(Box<WirePart>),
    /// A tool call.
    ToolCall(WireToolCall),
}

impl Delta {
    /// A whole part as a delta.
    pub fn part(part: WirePart) -> Delta {
        Delta::Part(Box::new(part))
    }

    fn generation(&self) -> WireGeneration {
        let mut output = WireMessage::assistant("");
        match self {
            Delta::Text(text) => output.text = Some(text.clone()),
            Delta::Thinking(text) => output.parts.push(WirePart::reasoning_delta(text.clone())),
            Delta::Part(part) => output.parts.push((**part).clone()),
            Delta::ToolCall(call) => output.tool_calls.push(call.clone()),
        }
        WireGeneration {
            output: Some(output),
            finish_reason: None,
        }
    }
}

/// How a streamed answer ended.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StreamEnd {
    /// Token counts, written on the last chunk.
    pub usage: Option<WireUsage>,
    /// Why the model stopped; `STOP` (or `TOOL_CALLS` with calls) when `None`.
    pub finish_reason: Option<String>,
}

/// Where a streaming model sends its deltas. Each [`Deltas::send`] is one chunk; the server holds
/// the newest until the next arrives or the model returns, so the model's last send is the chunk
/// marked `last`.
#[derive(Debug, Clone)]
pub struct Deltas {
    sender: mpsc::Sender<Vec<Delta>>,
    cancelled: watch::Receiver<bool>,
}

impl Deltas {
    /// Sends one chunk of deltas; `false` once the caller cancelled (stop generating then).
    pub async fn send(&self, deltas: Vec<Delta>) -> bool {
        !self.is_cancelled() && self.sender.send(deltas).await.is_ok()
    }

    /// Sends one chunk of text.
    pub async fn text(&self, text: impl Into<String>) -> bool {
        self.send(vec![Delta::Text(text.into())]).await
    }

    /// Whether the caller cancelled the stream.
    pub fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }
}

/// A model a server serves: an answering function, and optionally a streaming one. A
/// streamed request to a model without one is answered whole, as one chunk.
///
/// ```
/// use agentspaces::models::{Answer, Delta, Served, StreamEnd, WireUsage};
///
/// let echo = Served::new(|call| async move { Ok(Answer::text(call.last_user_text())) })
///     .streaming(|call, deltas| async move {
///         deltas.text("you said: ").await;
///         deltas.send(vec![Delta::Text(call.last_user_text())]).await;
///         Ok(StreamEnd { usage: Some(WireUsage::new(1, 1, 2)), finish_reason: None })
///     });
/// # let _ = echo;
/// ```
#[derive(Clone)]
pub struct Served {
    call: CallFn,
    stream: Option<StreamFn>,
}

impl Served {
    /// A model answered by `call`; an `Err` is the error response, naming the failure.
    pub fn new<F, Fut>(call: F) -> Served
    where
        F: Fn(ModelCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Answer, String>> + Send + 'static,
    {
        Served {
            call: Arc::new(move |model_call| Box::pin(call(model_call))),
            stream: None,
        }
    }

    /// This model streaming with `stream`, which sends its deltas and answers how it ended.
    #[must_use]
    pub fn streaming<F, Fut>(mut self, stream: F) -> Served
    where
        F: Fn(ModelCall, Deltas) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<StreamEnd, String>> + Send + 'static,
    {
        self.stream = Some(Arc::new(move |model_call, deltas| {
            Box::pin(stream(model_call, deltas))
        }));
        self
    }

    /// The streaming function, or the answering one sending its whole answer as one chunk.
    fn stream_fn(&self) -> StreamFn {
        if let Some(stream) = &self.stream {
            return stream.clone();
        }
        let call = self.call.clone();
        Arc::new(move |model_call, deltas: Deltas| {
            let answer = call(model_call);
            Box::pin(async move {
                let answer = answer.await?;
                deltas.send(answer.deltas()).await;
                Ok(StreamEnd {
                    usage: answer.usage,
                    finish_reason: Some(answer.finish()),
                })
            })
        })
    }
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Served")
            .field("streaming", &self.stream.is_some())
            .finish()
    }
}

/// Configures a [`ModelServer`] ([`ModelServer::builder`]).
#[derive(Debug)]
pub struct ModelServerBuilder {
    space: Space,
    served_by: String,
    models: Vec<(String, Served)>,
    lease: Duration,
    chunk_lease: Duration,
    response_lease: Duration,
    concurrency: usize,
}

impl ModelServerBuilder {
    /// Serves `name` with `model`. The first model named is the default, for requests that name
    /// none.
    #[must_use]
    pub fn model(mut self, name: impl Into<String>, model: Served) -> ModelServerBuilder {
        self.models.push((name.into(), model));
        self
    }

    /// The take lease, renewed at a third while a call runs (2 minutes by default).
    #[must_use]
    pub fn lease(mut self, lease: Duration) -> ModelServerBuilder {
        self.lease = lease;
        self
    }

    /// The lease of each stream chunk (2 minutes by default).
    #[must_use]
    pub fn chunk_lease(mut self, lease: Duration) -> ModelServerBuilder {
        self.chunk_lease = lease;
        self
    }

    /// The lease of each response (2 minutes by default).
    #[must_use]
    pub fn response_lease(mut self, lease: Duration) -> ModelServerBuilder {
        self.response_lease = lease;
        self
    }

    /// How many requests the server works at once (4 by default).
    #[must_use]
    pub fn concurrency(mut self, workers: usize) -> ModelServerBuilder {
        self.concurrency = workers.max(1);
        self
    }

    /// Starts serving, the workers spawned on the current Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`SpaceError::InvalidLease`] for a lease that is not positive or a take lease no longer
    /// than the space's take window, and [`PeerError::InvalidArgument`] when no model is named.
    pub fn start(self) -> Result<ModelServer, ModelError> {
        if self.models.is_empty() {
            return Err(ModelError::Space(
                PeerError::InvalidArgument("a model server needs at least one model".to_owned())
                    .into(),
            ));
        }
        let lease = Lease::try_from(self.lease)?;
        if lease.duration() <= self.space.take_window() {
            return Err(ModelError::Space(SpaceError::InvalidLease(format!(
                "the take lease {lease} must be longer than the take window {:?}",
                self.space.take_window()
            ))));
        }
        let inner = Arc::new(Inner {
            space: self.space,
            served_by: self.served_by,
            models: self.models,
            lease,
            chunk_lease: Lease::try_from(self.chunk_lease)?,
            response_lease: Lease::try_from(self.response_lease)?,
            served: AtomicU64::new(0),
        });
        let (halt, halted) = watch::channel(false);
        let workers = (0..self.concurrency)
            .map(|_| tokio::spawn(work(inner.clone(), halted.clone())))
            .collect();
        Ok(ModelServer {
            inner,
            halt,
            workers,
        })
    }
}

struct Inner {
    space: Space,
    served_by: String,
    models: Vec<(String, Served)>,
    lease: Lease,
    chunk_lease: Lease,
    response_lease: Lease,
    served: AtomicU64,
}

impl Inner {
    fn model(&self, name: &str) -> Option<&Served> {
        self.models.iter().find(|(n, _)| n == name).map(|(_, m)| m)
    }
}

/// Serves the fleet's model requests with the host's functions (the Java `ModelServer`). Each
/// worker takes a [`ModelRequest`] whose `model` it serves (the take renewed at a third of its
/// lease), writes a [`ModelAttempt`] with the next attempt number, calls the model, and completes
/// the take with the [`ModelResponse`] (or an error response naming the failure), so the answer
/// and the request's removal land together. A streamed request also writes [`ModelChunk`]s
/// (`seq` from 0, the last marked `last` with the usage) and stops on a [`ModelCancel`], still
/// completing with what it had. A server that dies lets its take lapse, and another serves the
/// request with the next attempt. The server never runs tools.
///
/// ```no_run
/// # async fn run(fleet: agentspaces::space::Fleet) -> Result<(), agentspaces::models::ModelError> {
/// use agentspaces::models::{Answer, ModelServer, Served, WirePart, WireUsage};
///
/// let server = ModelServer::builder(&fleet)
///     .model("edge-thinker", Served::new(|call| async move {
///         Ok(Answer::text(format!("you said {}", call.last_user_text()))
///             .with_part(WirePart::reasoning("it was short", None))
///             .with_usage(WireUsage::new(3, 5, 8)))
///     }))
///     .start()?;
/// // ...
/// server.stop(std::time::Duration::from_secs(5)).await;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ModelServer {
    inner: Arc<Inner>,
    halt: watch::Sender<bool>,
    workers: Vec<JoinHandle<()>>,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelServer")
            .field("space", &self.space.name())
            .field("served_by", &self.served_by)
            .field(
                "models",
                &self.models.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ModelServer {
    /// A server over the fleet's `model-requests` space, serving as this peer.
    pub fn builder(fleet: &Fleet) -> ModelServerBuilder {
        let served_by = fleet.peer().peer_id().to_owned();
        ModelServer::builder_over(fleet.space(DEFAULT_SPACE), served_by)
    }

    /// A server over `space`, stamping `served_by` on every answer.
    pub fn builder_over(space: Space, served_by: impl Into<String>) -> ModelServerBuilder {
        ModelServerBuilder {
            space,
            served_by: served_by.into(),
            models: Vec::new(),
            lease: Duration::from_secs(120),
            chunk_lease: Duration::from_secs(120),
            response_lease: Duration::from_secs(120),
            concurrency: 4,
        }
    }

    /// How many requests this server has answered.
    pub fn served(&self) -> u64 {
        self.inner.served.load(Ordering::Relaxed)
    }

    /// The model names served, the default first.
    pub fn models(&self) -> Vec<String> {
        self.inner.models.iter().map(|(n, _)| n.clone()).collect()
    }

    /// Stops taking requests and waits up to `grace` for the calls in hand to finish; a call
    /// still running then is abandoned, and its take lapses for another server.
    pub async fn stop(self, grace: Duration) {
        let _ = self.halt.send(true);
        let deadline = tokio::time::Instant::now() + grace;
        for mut worker in self.workers {
            if tokio::time::timeout_at(deadline, &mut worker)
                .await
                .is_err()
            {
                worker.abort();
            }
        }
    }
}

/// One worker: takes and serves until halted or the peer closes.
async fn work(inner: Arc<Inner>, halted: watch::Receiver<bool>) {
    let space = inner.space.halting_on(halted.clone());
    let names: Vec<Value> = inner
        .models
        .iter()
        .map(|(n, _)| Value::Text(n.clone()))
        .collect();
    let template = Template::of::<ModelRequest>().where_("model", Matcher::In(names));
    while !*halted.borrow() {
        match space
            .take_typed::<ModelRequest>(&template, inner.lease, Duration::from_secs(1))
            .await
        {
            Ok(Some(taken)) => {
                let (taken, request) = taken.into_parts();
                serve(&inner, taken, request).await;
            }
            Ok(None) => {}
            Err(SpaceError::Peer(PeerError::Closed)) => return,
            Err(error) => {
                tracing::warn!(%error, "model server: take failed");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

/// Serves one taken request and completes the take with the answer.
async fn serve(inner: &Inner, taken: Taken, request: ModelRequest) {
    let attempt = next_attempt(&inner.space, &request.request_id).await;
    if let Ok(lease) = Lease::try_from(ATTEMPT_LEASE) {
        let stamp = ModelAttempt {
            request_id: request.request_id.clone(),
            attempt,
            served_by: inner.served_by.clone(),
        };
        if let Err(error) = inner.space.write(&stamp, lease, Map::new()).await {
            tracing::debug!(%error, "model server: the attempt was not written");
        }
    }
    let model = if request.model.is_empty() {
        inner.models[0].0.clone()
    } else {
        request.model.clone()
    };
    let taken = Arc::new(Mutex::new(taken));
    let renewer = tokio::spawn(renew(taken.clone(), inner.lease));
    let call = ModelCall {
        request_id: request.request_id.clone(),
        model: model.clone(),
        messages: request.messages.clone(),
        options: request.options.clone(),
        tools: request.tools.clone(),
        requester: request.requester.clone(),
        attempt,
    };
    let response = match inner.model(&model) {
        None => failure(
            inner,
            &request,
            &model,
            attempt,
            format!("model '{model}' is not served by {}", inner.served_by),
        ),
        Some(served) if request.stream => stream(inner, served, call).await,
        Some(served) => match tokio::spawn((served.call)(call)).await {
            Ok(Ok(answer)) => ModelResponse {
                request_id: request.request_id.clone(),
                model: model.clone(),
                generations: vec![WireGeneration {
                    output: Some(answer.message()),
                    finish_reason: Some(answer.finish()),
                }],
                usage: answer.usage,
                error: None,
                served_by: inner.served_by.clone(),
                attempt,
            },
            Ok(Err(error)) => failure(inner, &request, &model, attempt, error),
            Err(join) => failure(
                inner,
                &request,
                &model,
                attempt,
                format!("the model failed: {join}"),
            ),
        },
    };
    renewer.abort();
    let taken = taken.lock().await;
    match taken
        .complete_with(&response, inner.response_lease, Map::new())
        .await
    {
        Ok(_) => {
            inner.served.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            tracing::warn!(%error, request = %request.request_id, "model server: the answer was not written")
        }
    }
}

fn failure(
    inner: &Inner,
    request: &ModelRequest,
    model: &str,
    attempt: i32,
    error: String,
) -> ModelResponse {
    ModelResponse {
        request_id: request.request_id.clone(),
        model: model.to_owned(),
        generations: Vec::new(),
        usage: None,
        error: Some(error),
        served_by: inner.served_by.clone(),
        attempt,
    }
}

/// Renews the take at a third of its lease until aborted.
async fn renew(taken: Arc<Mutex<Taken>>, lease: Lease) {
    let every = lease.duration() / 3;
    loop {
        tokio::time::sleep(every).await;
        if let Err(error) = taken.lock().await.renew(lease).await {
            tracing::debug!(%error, "model server: the renewal failed");
        }
    }
}

/// The attempt after the highest one written for `request_id`.
async fn next_attempt(space: &Space, request_id: &str) -> i32 {
    let template =
        Template::of::<ModelAttempt>().where_("requestId", Matcher::Eq(request_id.into()));
    space
        .read_all_typed::<ModelAttempt>(&template, 100)
        .await
        .map(|attempts| {
            attempts
                .iter()
                .map(|a| a.value().attempt)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
        + 1
}

/// Streams one call: the model's deltas as chunks, a cancel stopping it, and the whole response.
async fn stream(inner: &Inner, served: &Served, call: ModelCall) -> ModelResponse {
    let cancel_template = Template::of::<ModelCancel>()
        .where_("requestId", Matcher::Eq(call.request_id.as_str().into()));
    let mut cancels = inner.space.watch(&cancel_template).await.ok();
    let (cancel, cancelled) = watch::channel(false);
    let (sender, mut receiver) = mpsc::channel(64);
    let mut writer = ChunkWriter::new(inner, &call);
    let mut model = tokio::spawn((served.stream_fn())(
        call.clone(),
        Deltas { sender, cancelled },
    ));
    // A cancel written before the take (or before the watch) stops the stream at once.
    let mut stopped = inner
        .space
        .read_all(&cancel_template, 1)
        .await
        .is_ok_and(|found| !found.is_empty());
    let mut end: Option<Result<StreamEnd, String>> = None;
    let mut open = true;
    while !stopped && end.is_none() {
        tokio::select! {
            biased;
            cancelled = next_cancel(&mut cancels) => {
                if cancelled {
                    stopped = true;
                }
            }
            batch = receiver.recv(), if open => match batch {
                Some(batch) => writer.push(batch).await,
                None => open = false,
            },
            result = &mut model => {
                end = Some(match result {
                    Ok(result) => result,
                    Err(join) => Err(format!("the model failed: {join}")),
                });
                while let Ok(batch) = receiver.try_recv() {
                    writer.push(batch).await;
                }
            }
        }
    }
    if stopped {
        let _ = cancel.send(true);
        model.abort();
    }
    writer.finish(end, stopped).await
}

/// Resolves `true` at a written cancel, `false` for any other event; never without a watch.
async fn next_cancel(cancels: &mut Option<crate::space::SpaceEvents>) -> bool {
    match cancels {
        Some(events) => match events.next().await {
            Some(event) => event.kind == EventKind::Written,
            None => {
                *cancels = None;
                false
            }
        },
        None => std::future::pending().await,
    }
}

/// Writes one stream's chunks, holding the newest so the last is marked `last`, and gathers the
/// whole answer.
struct ChunkWriter<'a> {
    inner: &'a Inner,
    request_id: String,
    model: String,
    attempt: i32,
    seq: i32,
    held: Option<Vec<WireGeneration>>,
    text: String,
    calls: Vec<WireToolCall>,
    thinking: String,
    parts: Vec<WirePart>,
}

impl<'a> ChunkWriter<'a> {
    fn new(inner: &'a Inner, call: &ModelCall) -> ChunkWriter<'a> {
        ChunkWriter {
            inner,
            request_id: call.request_id.clone(),
            model: call.model.clone(),
            attempt: call.attempt,
            seq: 0,
            held: None,
            text: String::new(),
            calls: Vec::new(),
            thinking: String::new(),
            parts: Vec::new(),
        }
    }

    async fn push(&mut self, batch: Vec<Delta>) {
        if batch.is_empty() {
            return;
        }
        for delta in &batch {
            match delta {
                Delta::Text(text) => self.text.push_str(text),
                Delta::Thinking(text) => self.thinking.push_str(text),
                Delta::Part(part) => self.parts.push((**part).clone()),
                Delta::ToolCall(call) => self.calls.push(call.clone()),
            }
        }
        let generations = batch.iter().map(Delta::generation).collect();
        if let Some(previous) = self.held.replace(generations) {
            self.write(previous, false, None, None).await;
        }
    }

    async fn write(
        &mut self,
        deltas: Vec<WireGeneration>,
        last: bool,
        usage: Option<WireUsage>,
        error: Option<String>,
    ) {
        let chunk = ModelChunk {
            request_id: self.request_id.clone(),
            attempt: self.attempt,
            seq: self.seq,
            deltas,
            last,
            usage,
            error,
            served_by: self.inner.served_by.clone(),
        };
        self.seq += 1;
        if let Err(error) = self
            .inner
            .space
            .write(&chunk, self.inner.chunk_lease, Map::new())
            .await
        {
            tracing::warn!(%error, "model server: a chunk was not written");
        }
    }

    /// Writes the last chunk and answers the whole response.
    async fn finish(
        mut self,
        end: Option<Result<StreamEnd, String>>,
        cancelled: bool,
    ) -> ModelResponse {
        let (usage, finish, error) = match end {
            Some(Ok(end)) => (
                end.usage,
                Some(finish_reason(
                    end.finish_reason.as_deref(),
                    !self.calls.is_empty(),
                )),
                None,
            ),
            Some(Err(error)) => (None, None, Some(error)),
            None => (None, None, None),
        };
        let mut deltas = self.held.take().unwrap_or_default();
        match deltas.last_mut() {
            Some(generation) => generation.finish_reason.clone_from(&finish),
            None => deltas.push(WireGeneration {
                output: None,
                finish_reason: finish.clone(),
            }),
        }
        self.write(deltas, true, usage, error.clone()).await;
        // A stream that ended well answers with its parts; a cancelled or failed one with the
        // flat message it had, as the Java servers do.
        let parts = if cancelled || error.is_some() {
            Vec::new()
        } else if self.parts.iter().any(WirePart::is_reasoning) || self.thinking.is_empty() {
            self.parts
        } else {
            let mut parts = vec![WirePart::reasoning(self.thinking, None)];
            parts.extend(self.parts);
            parts
        };
        ModelResponse {
            request_id: self.request_id,
            model: self.model,
            generations: vec![WireGeneration {
                output: Some(WireMessage::assistant_with(self.text, self.calls, parts)),
                finish_reason: finish,
            }],
            usage,
            error,
            served_by: self.inner.served_by.clone(),
            attempt: self.attempt,
        }
    }
}
