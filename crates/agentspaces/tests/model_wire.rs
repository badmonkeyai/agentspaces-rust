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

//! The fleet model service and the session log ([`agentspaces::models`],
//! [`agentspaces::sessions`]) between Rust peers on the in-memory network, joined through one
//! relaying fake seed, with scripted models only: a call and its reasoning, a server that
//! refuses, an untrusted server, a stream (its order, a restart on a higher attempt after a
//! server dies, a cancel, a timeout), and a session's appends, active view, compaction, turns,
//! concurrent appenders, and deletion.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentspaces::clock::{SharedClock, SystemClock};
use agentspaces::group::GroupSpec;
use agentspaces::models::{
    Answer, Delta, ModelAttempt, ModelCancel, ModelChunk, ModelClient, ModelError, ModelRequest,
    ModelResponse, ModelServer, Served, SessionEventRecord, SessionLock, StreamEnd, StreamEvent,
    Trust, WireGeneration, WireMessage, WirePart, WirePayload, WireUsage,
};
use agentspaces::peer::Peer;
use agentspaces::sessions::Sessions;
use agentspaces::space::{Fleet, Lease, Space, Template};
use agentspaces::transport::memory::MemoryNetwork;
use agentspaces::wire::cbor::Map;
use agentspaces::wire::filters::Matcher;
use agentspaces::wire::identity::Identity;
use agentspaces::wire::ids;
use support::{FakeSeed, PATIENCE, config};
use tokio::time::Instant;

const SEED: &str = "127.0.0.1:7830";
const FOUNDING: &str = "agentspaces-rust-model-wire";
/// The settle window of every take here (a Java space's 200 ms).
const SETTLE: Duration = Duration::from_millis(200);

fn system() -> SharedClock {
    Arc::new(SystemClock)
}

/// A relaying seed on a fresh network.
struct Net {
    network: MemoryNetwork,
    _seed: FakeSeed,
}

impl Net {
    fn new() -> Net {
        let network = MemoryNetwork::new();
        let group = ids::group_id_from_founding(FOUNDING.as_bytes());
        let seed = FakeSeed::start_relay(&network, SEED, &group, system());
        Net {
            network,
            _seed: seed,
        }
    }

    async fn member(&self) -> Fleet {
        let identity = Identity::generate().expect("identity");
        let group = GroupSpec::FoundingText(FOUNDING.to_owned());
        let peer = Peer::start(config(&self.network, identity, group, &[SEED], system()))
            .await
            .expect("the peer starts");
        Fleet::from_peer(peer)
    }
}

fn requests(fleet: &Fleet) -> Space {
    fleet.space("model-requests").with_settle(SETTLE)
}

fn client(fleet: &Fleet) -> ModelClient {
    ModelClient::over(requests(fleet), fleet.peer().peer_id()).with_timeout(Duration::from_secs(30))
}

fn sessions(fleet: &Fleet) -> Sessions {
    Sessions::over(fleet.space("conversations").with_settle(SETTLE))
}

fn server(fleet: &Fleet, name: &str, model: Served) -> ModelServer {
    ModelServer::builder_over(requests(fleet), fleet.peer().peer_id())
        .model(name, model)
        .concurrency(2)
        .start()
        .expect("the server starts")
}

fn signature(data: &str) -> WirePayload {
    WirePayload::new("scripted", "signature", data)
}

/// The scripted thinker: answers `"thinks: <last user line>"`, one signed reasoning part, usage
/// (3, 5, 8); and says how many earlier signed reasoning parts it was handed back.
fn thinker() -> Served {
    Served::new(|call| async move {
        let handed_back = call
            .messages
            .iter()
            .flat_map(WireMessage::reasoning)
            .filter(|p| p.payload.as_ref().is_some_and(|s| s.data == "sig-1"))
            .count();
        Ok(
            Answer::text(format!("thinks: {} ({handed_back})", call.last_user_text()))
                .with_part(WirePart::reasoning("weighed it", Some(signature("sig-1"))))
                .with_usage(WireUsage::new(3, 5, 8)),
        )
    })
}

/// Waits until `check` holds, checking every 50 ms; panics naming `what` after `patience`.
async fn wait_for(what: &str, patience: Duration, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + patience;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn next_event(
    stream: &mut agentspaces::models::ModelStream,
) -> Result<StreamEvent, ModelError> {
    tokio::time::timeout(PATIENCE * 3, stream.next())
        .await
        .expect("an event in time")
        .expect("the stream is open")
}

fn on_request<T: agentspaces::Entry>(request_id: &str) -> Template {
    Template::of::<T>().where_("requestId", Matcher::Eq(request_id.into()))
}

// ------------------------------------------------------------------------------- calls

/// A call is answered by the peer that serves the model, its reasoning and signature intact;
/// handed back as the next turn's message, the reasoning reaches the server unchanged; the
/// answered response is retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_carries_reasoning_both_ways() {
    let net = Net::new();
    let caller = net.member().await;
    let serving = net.member().await;
    let server = server(&serving, "thinker", thinker());
    let models = client(&caller);

    let started = Instant::now();
    let question = WireMessage::user("Which way to Basel?");
    let reply = models
        .chat("thinker", std::slice::from_ref(&question), None, &[])
        .await
        .expect("a reply");
    eprintln!("first call answered in {:?}", started.elapsed());
    assert_eq!(reply.text(), "thinks: Which way to Basel? (0)");
    assert_eq!(reply.served_by, serving.peer().peer_id());
    assert_eq!(reply.attempt, 1);
    assert_eq!(reply.usage, Some(WireUsage::new(3, 5, 8)));
    assert_eq!(reply.finish_reason.as_deref(), Some("STOP"));
    let reasoning: Vec<&WirePart> = reply.reasoning().collect();
    assert_eq!(reasoning.len(), 1);
    assert_eq!(reasoning[0].text, "weighed it");
    assert_eq!(reasoning[0].payload, Some(signature("sig-1")));
    // Complete parts for Java readers: the reasoning, then the text.
    let kinds: Vec<&str> = reply
        .message
        .parts
        .iter()
        .map(|p| p.kind.as_str())
        .collect();
    assert_eq!(kinds, ["reasoning", "text"]);

    let next = models
        .chat(
            "thinker",
            &[
                question,
                reply.message.clone(),
                WireMessage::user("And after that?"),
            ],
            None,
            &[],
        )
        .await
        .expect("a second reply");
    assert_eq!(next.text(), "thinks: And after that? (1)");

    // The server stamped its attempts, and the answered responses are retired.
    let attempts = requests(&caller)
        .read_all_typed::<ModelAttempt>(&on_request::<ModelAttempt>(&reply.request_id), 10)
        .await
        .expect("attempts");
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].value().attempt, 1);
    let responses = Template::of::<ModelResponse>();
    wait_for("the responses retired", PATIENCE, async || {
        requests(&caller)
            .read_all(&responses, 10)
            .await
            .expect("read")
            .is_empty()
    })
    .await;
    assert_eq!(server.served(), 2);
    server.stop(Duration::from_secs(5)).await;
}

/// A model that fails is answered with an error response naming the failure, which the call
/// raises.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_refuses_answers_an_error() {
    let net = Net::new();
    let caller = net.member().await;
    let serving = net.member().await;
    let refusing = Served::new(|_call| async { Err::<Answer, _>("quota exhausted".to_owned()) });
    let server = server(&serving, "refuser", refusing);
    let error = client(&caller)
        .ask("refuser", "hello")
        .await
        .expect_err("an error");
    match error {
        ModelError::Server { served_by, error } => {
            assert_eq!(served_by, serving.peer().peer_id());
            assert_eq!(error, "quota exhausted");
        }
        other => panic!("not a server error: {other}"),
    }
    server.stop(Duration::from_secs(5)).await;
}

/// Answers from servers the trust function refuses are ignored: the call times out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_untrusted_server_is_not_heard() {
    let net = Net::new();
    let caller = net.member().await;
    let serving = net.member().await;
    let server = server(&serving, "thinker", thinker());
    let untrusting = client(&caller)
        .with_timeout(Duration::from_secs(3))
        .with_trust(Trust::new(|_issuer, _model| false));
    let error = untrusting
        .ask("thinker", "hello")
        .await
        .expect_err("no answer");
    assert!(matches!(error, ModelError::NoAnswer { .. }), "{error}");
    // The server did answer.
    wait_for("the server's answer", PATIENCE, async || {
        server.served() == 1
    })
    .await;
    server.stop(Duration::from_secs(5)).await;
}

// ------------------------------------------------------------------------------- streams

/// A stream delivers the model's deltas in order, thinking and a signed reasoning part among
/// them; the last chunk carries the usage, and the server completes with the whole answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_delivers_its_deltas_in_order() {
    let net = Net::new();
    let caller = net.member().await;
    let serving = net.member().await;
    let streaming = thinker().streaming(|call, deltas| async move {
        deltas.send(vec![Delta::Thinking("weighing ".into())]).await;
        deltas.text("thinks: ").await;
        deltas
            .send(vec![
                Delta::Text(call.last_user_text()),
                Delta::part(WirePart::reasoning("weighed it", Some(signature("sig-1")))),
            ])
            .await;
        Ok(StreamEnd {
            usage: Some(WireUsage::new(3, 5, 8)),
            finish_reason: None,
        })
    });
    let server = server(&serving, "thinker", streaming);
    let mut stream = client(&caller)
        .stream("thinker", &[WireMessage::user("Basel?")], None, &[])
        .await
        .expect("a stream");
    let request_id = stream.request_id().to_owned();
    let mut texts = Vec::new();
    let mut reasoning = Vec::new();
    let reply = loop {
        match next_event(&mut stream).await.expect("no error") {
            StreamEvent::Text(text) => texts.push(text),
            StreamEvent::Reasoning(part) => reasoning.push(part),
            StreamEvent::Done(reply) => break reply,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(texts, ["thinks: ", "Basel?"]);
    assert_eq!(reasoning.len(), 2);
    assert!(reasoning[0].is_partial());
    assert_eq!(reasoning[1].payload, Some(signature("sig-1")));
    assert_eq!(reply.text(), "thinks: Basel?");
    assert_eq!(reply.usage, Some(WireUsage::new(3, 5, 8)));
    assert_eq!(reply.served_by, serving.peer().peer_id());
    let whole: Vec<&WirePart> = reply.reasoning().collect();
    assert_eq!(whole.len(), 1);
    assert_eq!(whole[0].payload, Some(signature("sig-1")));
    assert!(
        stream.next().await.is_none(),
        "the stream ends after its reply"
    );

    // Three chunks, seq 0 to 2, the last marked; the response holds the whole answer.
    let chunks = requests(&caller)
        .read_all_typed::<ModelChunk>(&on_request::<ModelChunk>(&request_id), 10)
        .await
        .expect("chunks");
    let mut seqs: Vec<(i32, bool)> = chunks
        .iter()
        .map(|c| (c.value().seq, c.value().last))
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, [(0, false), (1, false), (2, true)]);
    wait_for("the server's answer", PATIENCE, async || {
        server.served() == 1
    })
    .await;
    server.stop(Duration::from_secs(5)).await;
}

/// A server that dies mid-stream lets its take lapse; another takes the request with the next
/// attempt, and the stream starts over from that attempt's first chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_restarts_on_a_higher_attempt() {
    let net = Net::new();
    let caller = net.member().await;
    let dying = net.member().await;
    let serving = net.member().await;
    let mut stream = client(&caller)
        .stream("thinker", &[WireMessage::user("Basel?")], None, &[])
        .await
        .expect("a stream");
    let request_id = stream.request_id().to_owned();

    // The first server takes the request for 2 s, stamps attempt 1, streams one chunk, and dies.
    let space = requests(&dying);
    let taken = space
        .take_typed::<ModelRequest>(
            &Template::of::<ModelRequest>().where_("model", Matcher::Eq("thinker".into())),
            Lease::parse("2s").expect("lease"),
            PATIENCE,
        )
        .await
        .expect("take")
        .expect("the request");
    assert_eq!(taken.value().request_id, request_id);
    let attempt = ModelAttempt {
        request_id: request_id.clone(),
        attempt: 1,
        served_by: dying.peer().peer_id().to_owned(),
    };
    space
        .write(&attempt, Lease::parse("10m").expect("lease"), Map::new())
        .await
        .expect("attempt");
    let chunk = ModelChunk {
        request_id: request_id.clone(),
        attempt: 1,
        seq: 0,
        deltas: vec![WireGeneration {
            output: Some(WireMessage::assistant("half an ")),
            finish_reason: None,
        }],
        served_by: dying.peer().peer_id().to_owned(),
        ..ModelChunk::default()
    };
    space
        .write(&chunk, Lease::parse("2m").expect("lease"), Map::new())
        .await
        .expect("chunk");
    assert_eq!(
        next_event(&mut stream).await.expect("text"),
        StreamEvent::Text("half an ".into())
    );
    taken.into_parts().0.release();

    // The second server takes it once the hold lapses.
    let started = Instant::now();
    let streaming = thinker().streaming(|call, deltas| async move {
        deltas.text("thinks: ").await;
        deltas.text(call.last_user_text()).await;
        Ok(StreamEnd::default())
    });
    let server = server(&serving, "thinker", streaming);
    assert_eq!(
        next_event(&mut stream).await.expect("restart"),
        StreamEvent::Restart { from: 1, to: 2 }
    );
    eprintln!(
        "restarted {:?} after the first server died",
        started.elapsed()
    );
    assert_eq!(
        next_event(&mut stream).await.expect("text"),
        StreamEvent::Text("thinks: ".into())
    );
    assert_eq!(
        next_event(&mut stream).await.expect("text"),
        StreamEvent::Text("Basel?".into())
    );
    let StreamEvent::Done(reply) = next_event(&mut stream).await.expect("done") else {
        panic!("a reply");
    };
    assert_eq!(reply.text(), "thinks: Basel?");
    assert_eq!(reply.attempt, 2);
    assert_eq!(reply.served_by, serving.peer().peer_id());
    server.stop(Duration::from_secs(5)).await;
}

/// Cancelling a stream writes a `ModelCancel`; the server stops the model and still completes
/// the request with what it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_stream_stops_the_server() {
    let net = Net::new();
    let caller = net.member().await;
    let serving = net.member().await;
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = stopped.clone();
    let endless = Served::new(|_call| async { Ok(Answer::text("unused")) }).streaming(
        move |_call, deltas| {
            let flag = flag.clone();
            async move {
                /// Marks the model stopped when the server drops its future.
                struct Stopped(Arc<AtomicBool>);
                impl Drop for Stopped {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _stopped = Stopped(flag);
                let mut n = 0;
                while deltas.text(format!("{n} ")).await {
                    n += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(StreamEnd::default())
            }
        },
    );
    let server = server(&serving, "endless", endless);
    let models = client(&caller);
    let mut stream = models
        .stream("endless", &[WireMessage::user("count")], None, &[])
        .await
        .expect("a stream");
    let request_id = stream.request_id().to_owned();
    assert_eq!(
        next_event(&mut stream).await.expect("text"),
        StreamEvent::Text("0 ".into())
    );
    let cancelled_at = Instant::now();
    stream.cancel().await;

    let cancels = requests(&caller)
        .read_all_typed::<ModelCancel>(&on_request::<ModelCancel>(&request_id), 10)
        .await
        .expect("cancels");
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].value().requester, caller.peer().peer_id());
    wait_for("the model stopped", PATIENCE, async || {
        stopped.load(Ordering::SeqCst)
    })
    .await;
    eprintln!(
        "the model stopped {:?} after the cancel",
        cancelled_at.elapsed()
    );
    let responses = on_request::<ModelResponse>(&request_id);
    wait_for("the server's answer", PATIENCE, async || {
        !requests(&caller)
            .read_all(&responses, 1)
            .await
            .expect("read")
            .is_empty()
    })
    .await;
    let response = requests(&caller)
        .read_all_typed::<ModelResponse>(&responses, 1)
        .await
        .expect("read")
        .remove(0)
        .into_value();
    assert_eq!(response.error, None);
    let text = response.generations[0]
        .output
        .as_ref()
        .expect("output")
        .content();
    assert!(text.starts_with("0 "), "the partial answer: {text:?}");
    let last = requests(&caller)
        .read_all_typed::<ModelChunk>(&on_request::<ModelChunk>(&request_id), 100)
        .await
        .expect("chunks")
        .into_iter()
        .filter(|c| c.value().last)
        .count();
    assert_eq!(last, 1, "one last chunk");
    server.stop(Duration::from_secs(5)).await;
}

/// A stream nobody serves times out and writes a `ModelCancel`; a call nobody serves times out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unserved_model_times_out() {
    let net = Net::new();
    let caller = net.member().await;
    let models = client(&caller).with_timeout(Duration::from_secs(1));
    let mut stream = models
        .stream("nobody", &[WireMessage::user("hello")], None, &[])
        .await
        .expect("a stream");
    let request_id = stream.request_id().to_owned();
    let error = next_event(&mut stream).await.expect_err("a timeout");
    assert!(matches!(error, ModelError::StreamTimeout { .. }), "{error}");
    let cancels = requests(&caller)
        .read_all_typed::<ModelCancel>(&on_request::<ModelCancel>(&request_id), 10)
        .await
        .expect("cancels");
    assert_eq!(cancels.len(), 1);
    let error = models.ask("nobody", "hello").await.expect_err("no answer");
    assert!(matches!(error, ModelError::NoAnswer { .. }), "{error}");
}

// ------------------------------------------------------------------------------- sessions

/// Appends create the session and write events under its lock (the next seq, one version per
/// append); another member reads the active view; a compaction boundary narrows it; a turn
/// sends the history and appends both sides; deletion removes everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_appends_views_compacts_turns_and_deletes() {
    let net = Net::new();
    let a = net.member().await;
    let b = net.member().await;
    let log_a = sessions(&a).with_agent("rust");
    let log_b = sessions(&b);

    assert!(!log_a.exists("trip-1").await.expect("exists"));
    let seqs = log_a
        .append(
            "trip-1",
            &[
                WireMessage::system("Be brief."),
                WireMessage::user("Basel?"),
            ],
        )
        .await
        .expect("append");
    assert_eq!(seqs, [1, 2]);
    let signed = WireMessage::assistant_with(
        "Take the ICE.",
        vec![],
        vec![WirePart::reasoning("checked", Some(signature("sig-1")))],
    );
    assert_eq!(
        log_a
            .append("trip-1", std::slice::from_ref(&signed))
            .await
            .expect("append"),
        [3]
    );
    assert!(log_a.exists("trip-1").await.expect("exists"));

    let messages = log_a.messages("trip-1").await.expect("messages");
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[2], signed, "every part kept");
    let events = log_a.events("trip-1").await.expect("events");
    let shape: Vec<(i64, i64, &str)> = events
        .iter()
        .map(|e| (e.seq, e.version, e.message_type.as_str()))
        .collect();
    assert_eq!(
        shape,
        [(1, 1, "SYSTEM"), (2, 1, "USER"), (3, 2, "ASSISTANT")]
    );
    assert!(
        events
            .iter()
            .all(|e| e.event_type == "MESSAGE" && e.timestamp.is_some())
    );

    // The other member reads the same view once the entries reach it.
    wait_for("the view on b", PATIENCE, async || {
        log_b.messages("trip-1").await.expect("messages").len() == 3
    })
    .await;
    assert_eq!(log_b.messages("trip-1").await.expect("messages")[2], signed);

    // A compaction boundary, written under the lock as a Java store writes one, keeps the
    // system message, then what follows.
    let lock = log_a
        .space()
        .take_typed::<SessionLock>(
            &Template::of::<SessionLock>().where_("sessionId", Matcher::Eq("trip-1".into())),
            Lease::parse("30s").expect("lease"),
            PATIENCE,
        )
        .await
        .expect("take")
        .expect("the lock");
    assert_eq!((lock.value().seq, lock.value().version), (3, 2));
    let boundary = SessionEventRecord {
        event_id: "boundary-1".into(),
        session_id: "trip-1".into(),
        seq: 4,
        version: 3,
        timestamp: Some("2026-12-06T10:00:00Z".into()),
        event_type: "COMPACTION".into(),
        payload: [
            (
                "pinnedEventIds".to_owned(),
                format!("[\"{}\"]", events[0].event_id),
            ),
            ("summaryEventIds".to_owned(), "[]".to_owned()),
            ("preservedEventIds".to_owned(), "[]".to_owned()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let hour = Lease::parse("1h").expect("lease");
    log_a
        .space()
        .write(&boundary, hour, Map::new())
        .await
        .expect("boundary");
    let head = SessionLock {
        session_id: "trip-1".into(),
        seq: 4,
        version: 3,
    };
    lock.taken()
        .complete_with(&head, hour, Map::new())
        .await
        .expect("the lock back");
    let view = log_a.messages("trip-1").await.expect("messages");
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].role, "system");

    // A turn: the active view and the new line to the model, both appended after the boundary.
    let serving = net.member().await;
    let server = server(&serving, "thinker", thinker());
    let models = client(&a);
    let turn = log_a
        .turn(
            "trip-1",
            &models,
            "thinker",
            &[WireMessage::user("And then?")],
        )
        .await
        .expect("a turn");
    assert_eq!(
        turn.reply.text(),
        "thinks: And then? (0)",
        "the signed reply was compacted away"
    );
    assert_eq!(turn.seqs, [5, 6]);
    let view: Vec<String> = log_a
        .messages("trip-1")
        .await
        .expect("messages")
        .iter()
        .map(|m| format!("{}:{}", m.role, m.content()))
        .collect();
    assert_eq!(
        view,
        [
            "system:Be brief.",
            "user:And then?",
            "assistant:thinks: And then? (0)"
        ]
    );

    log_a.delete("trip-1").await.expect("delete");
    assert!(!log_a.exists("trip-1").await.expect("exists"));
    assert!(log_a.events("trip-1").await.expect("events").is_empty());
    server.stop(Duration::from_secs(5)).await;
}

/// Two members appending to one session at once take turns at its lock: every seq once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appenders_take_turns_at_the_lock() {
    let net = Net::new();
    let a = net.member().await;
    let b = net.member().await;
    let log_a = sessions(&a);
    let log_b = sessions(&b);
    log_a
        .append("shared", &[WireMessage::user("first")])
        .await
        .expect("append");
    wait_for("the session on b", PATIENCE, async || {
        log_b.exists("shared").await.expect("exists")
    })
    .await;
    let started = Instant::now();
    let lines_a = [WireMessage::user("a1"), WireMessage::user("a2")];
    let lines_b = [WireMessage::user("b1"), WireMessage::user("b2")];
    let (from_a, from_b) = tokio::join!(
        log_a.append("shared", &lines_a),
        log_b.append("shared", &lines_b),
    );
    eprintln!("two concurrent appends took {:?}", started.elapsed());
    let mut seqs = from_a.expect("a appends");
    seqs.extend(from_b.expect("b appends"));
    seqs.sort_unstable();
    assert_eq!(seqs, [2, 3, 4, 5]);
    wait_for("every event on a", PATIENCE, async || {
        log_a.events("shared").await.expect("events").len() == 5
    })
    .await;
    let events = log_a.events("shared").await.expect("events");
    let versions: Vec<i64> = events.iter().map(|e| e.version).collect();
    assert_eq!(versions[0], 1);
    assert!(versions[1..].iter().all(|v| *v == 2 || *v == 3));
}
