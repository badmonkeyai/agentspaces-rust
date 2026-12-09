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

//! The interop peer's line contract, end to end over TCP: a listening Rust peer founds the
//! group, two `model-wire-peer` processes join through it, and each command is answered in the
//! shape the cross-language test reads.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use agentspaces::group::GroupSpec;
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig};
use agentspaces::wire::identity::Identity;
use serde_json::{Value, json};

const FOUNDING: &str = "agentspaces-rust-model-wire-peer";
const PATIENCE: Duration = Duration::from_secs(60);

/// One running peer process and its output lines.
struct Process {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl Process {
    fn start(seed: &str) -> Process {
        let mut child = Command::new(env!("CARGO_BIN_EXE_model-wire-peer"))
            .args([seed, FOUNDING])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the peer starts");
        let stdout = child.stdout.take().expect("stdout");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Process {
            child,
            stdin,
            lines,
        }
    }

    fn line(&self) -> Value {
        let line = self
            .lines
            .recv_timeout(PATIENCE)
            .expect("a line from the peer in time");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON: {line:?}: {e}"))
    }

    fn ask(&mut self, command: &Value) -> Value {
        let stdin = self.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{command}").expect("write");
        stdin.flush().expect("flush");
        self.line()
    }

    fn quit(mut self) {
        self.ask_quit();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                assert!(status.success(), "the peer exits cleanly: {status}");
                return;
            }
            assert!(Instant::now() < deadline, "the peer did not exit");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn ask_quit(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = writeln!(stdin, "{}", json!({ "cmd": "quit" }));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn thinker_reasoning() -> Value {
    json!([{ "text": "rust weighed it", "provider": "rust", "kind": "signature", "data": "sig-rust" }])
}

#[test]
fn the_peer_answers_every_command_of_the_contract() {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let config = PeerConfig::new(
        Identity::generate().expect("identity"),
        GroupSpec::FoundingText(FOUNDING.to_owned()),
    )
    .listen_on(ListenerSpec::tcp("127.0.0.1:0"));
    let hub = runtime
        .block_on(Peer::start(config))
        .expect("the hub starts");
    let seed = hub.listen_addrs()[0].address();

    let mut one = Process::start(&seed);
    let mut two = Process::start(&seed);
    let ready = one.line();
    assert_eq!(ready["ready"], true, "{ready}");
    assert_eq!(ready["lang"], "rust");
    let one_id = ready["peer"].as_str().expect("a peer id").to_owned();
    let two_id = two.line()["peer"].as_str().expect("a peer id").to_owned();

    let chat = one.ask(&json!({ "cmd": "chat", "model": "rust-thinker", "text": "hello" }));
    let answer = &chat["chat"];
    assert_eq!(answer["text"], "rust answers: hello", "{chat}");
    assert_eq!(answer["reasoning"], thinker_reasoning());
    assert_eq!(answer["usage"], json!([3, 5, 8]));
    let served_by = answer["servedBy"].as_str().expect("servedBy");
    assert!(served_by == one_id || served_by == two_id, "{chat}");

    let stream = two.ask(&json!({ "cmd": "stream", "model": "rust-thinker", "text": "streamed" }));
    assert_eq!(
        stream,
        json!({ "stream": { "text": "rust answers: streamed", "deltas": 2, "reasoning": thinker_reasoning() } })
    );

    let turn = one
        .ask(&json!({ "cmd": "turn", "session": "s-1", "model": "rust-thinker", "text": "first" }));
    assert_eq!(
        turn,
        json!({ "turn": { "text": "rust answers: first", "seqs": [1, 2] } })
    );

    // The other process reads the session once it has replicated, and takes the next turn.
    let deadline = Instant::now() + PATIENCE;
    let read = loop {
        let read = two.ask(&json!({ "cmd": "read", "session": "s-1" }));
        if read["read"]["messages"]
            .as_array()
            .is_some_and(|m| m.len() == 2)
        {
            break read;
        }
        assert!(
            Instant::now() < deadline,
            "the session never reached the second peer: {read}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        read["read"]["messages"],
        json!([
            { "role": "user", "text": "first", "reasoning": [] },
            { "role": "assistant", "text": "rust answers: first",
              "reasoning": [{ "provider": "rust", "data": "sig-rust" }] }
        ])
    );
    let turn = two.ask(
        &json!({ "cmd": "turn", "session": "s-1", "model": "rust-thinker", "text": "second" }),
    );
    assert_eq!(
        turn,
        json!({ "turn": { "text": "rust answers: second", "seqs": [3, 4] } })
    );

    let error = one.ask(&json!({ "cmd": "fly" }));
    assert!(
        error["error"].as_str().is_some_and(|e| e.contains("fly")),
        "{error}"
    );
    let error = one.ask(&json!({ "cmd": "chat", "text": "no model" }));
    assert!(error["error"].is_string(), "{error}");

    one.quit();
    two.quit();
    runtime.block_on(hub.close()).expect("the hub closes");
}
