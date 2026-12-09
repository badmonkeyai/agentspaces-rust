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
//! A peer finds its seeds through the chain and asks again when they go away: a member with no configured seed joins the hub a beacon
//! document names; the hub goes away and the document names another; the member's redial round
//! reaches no one, it asks the chain again, and it links to the new hub. And a chain under
//! `require` that answers nothing fails the start, naming the trace.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentspaces::bootstrap::{
    BeaconLocator, BeaconRequest, Bootstrap, BootstrapChain, LocatePolicy,
};
use agentspaces::group::GroupSpec;
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig, default_dialers};
use agentspaces::wire::beacon::{self, Group};
use agentspaces::wire::identity::Identity;
use agentspaces_bootstrap::{UrlLocator, UrlOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FOUNDING: &str = "reask-test-group";

async fn hub() -> (Peer, String) {
    let mut config = PeerConfig::new(
        Identity::generate().unwrap(),
        GroupSpec::FoundingText(FOUNDING.to_owned()),
    );
    config = config.listen_on(ListenerSpec::tcp("127.0.0.1:0"));
    let peer = Peer::start(config).await.expect("the hub starts");
    let address = peer.listen_addrs()[0].address();
    (peer, address)
}

fn document(issuer: &Identity, seed: &str) -> Vec<u8> {
    beacon::to_json(
        &beacon::sign_document(
            issuer,
            "2026-11-26T00:00:00Z",
            1,
            vec![Group::new("reask").with_seed("tcp", seed)],
        )
        .unwrap(),
    )
}

/// Serves whatever the shared document holds now, or 404 when it holds nothing.
async fn serve(current: Arc<Mutex<Vec<u8>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/.well-known/agentspaces/beacon.json",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let body = current.lock().unwrap().clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 2048];
                let _ = socket.read(&mut buffer).await;
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            });
        }
    });
    url
}

fn chain(url: &str, policy: LocatePolicy) -> Bootstrap {
    let options = UrlOptions {
        allow_plain: true,
        allow_private: true,
        ..UrlOptions::default()
    };
    let locator: Arc<dyn BeaconLocator> =
        Arc::new(UrlLocator::new(vec![url.to_owned()], options).unwrap());
    Bootstrap::new(
        BootstrapChain::new(vec![locator])
            .expand_names(false)
            .policy(policy),
        BeaconRequest::new("reask", None, "tcp"),
    )
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check().await {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_finds_its_hub_through_the_chain_and_asks_again_when_it_goes() {
    let issuer = Identity::generate().unwrap();
    let (first, first_address) = hub().await;
    let (second, second_address) = hub().await;
    let current = Arc::new(Mutex::new(document(&issuer, &first_address)));
    let url = serve(Arc::clone(&current)).await;

    let member_identity = Identity::generate().unwrap();
    let member_id = member_identity.peer_id().to_owned();
    let mut config = PeerConfig::new(
        member_identity,
        GroupSpec::FoundingText(FOUNDING.to_owned()),
    );
    config.dialers = default_dialers();
    config.reconnect_interval = Duration::from_millis(50);
    config.dial_timeout = Duration::from_secs(2);
    config.bootstrap = Some(chain(
        &url,
        LocatePolicy {
            min_interval: Some(Duration::from_millis(200)),
            max_interval: Some(Duration::from_secs(2)),
            ..LocatePolicy::default()
        },
    ));
    assert!(
        config.seeds.is_empty(),
        "no configured seed: the chain is the only way in"
    );
    let member = Peer::start(config)
        .await
        .expect("the member starts through the chain");
    eventually("the first hub links the member", || {
        let first = first.clone();
        let id = member_id.clone();
        async move { first.linked_members().await.contains(&id) }
    })
    .await;

    *current.lock().unwrap() = document(&issuer, &second_address);
    let started = Instant::now();
    let _ = first.close().await;
    eventually(
        "the member re-asks the chain and links to the second hub",
        || {
            let second = second.clone();
            let id = member_id.clone();
            async move { second.linked_members().await.contains(&id) }
        },
    )
    .await;
    eprintln!(
        "[measure] re-ask to a new hub: {} ms after the first hub closed",
        started.elapsed().as_millis()
    );
    let _ = member.close().await;
    let _ = second.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn under_require_a_chain_that_answers_nothing_fails_the_start() {
    let url = serve(Arc::new(Mutex::new(Vec::new()))).await;
    let mut config = PeerConfig::new(
        Identity::generate().unwrap(),
        GroupSpec::FoundingText(FOUNDING.to_owned()),
    );
    config.dialers = default_dialers();
    config.bootstrap = Some(chain(
        &url,
        LocatePolicy {
            require: true,
            ..LocatePolicy::default()
        },
    ));
    let error = match Peer::start(config).await {
        Ok(_) => panic!("the start fails"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("bootstrap.require"), "{error}");
    assert!(
        error.contains("url"),
        "the trace names the locator: {error}"
    );
}
