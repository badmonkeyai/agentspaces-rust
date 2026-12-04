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
//! The Rust chain against the Java PWS (the personal workspace peer and beacon): a Rust peer that knows only the home group's id and the PWS's beacon URL joins
//! through the signed document, takes the founding from it (no GROUP_AD from a seed), and the PWS
//! lists it as a member.
//!
//! Opt-in, as the other Java interop tests: `cargo test -p agentspaces-bootstrap -- --ignored java`.
//! It runs `java -jar` on `$PWS_JAR`, default the workspace's
//! `agentspaces-pws/target/agentspaces-pws-0.7.0-exec.jar`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agentspaces::bootstrap::{BeaconLocator, BeaconRequest, Bootstrap, BootstrapChain};
use agentspaces::group::GroupSpec;
use agentspaces::peer::{Peer, PeerConfig, default_dialers};
use agentspaces::wire::identity::Identity;
use agentspaces_bootstrap::{UrlLocator, UrlOptions};

struct Pws {
    child: Child,
    dir: PathBuf,
}

impl Drop for Pws {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_pws() -> (Pws, serde_json::Value) {
    let jar = std::env::var("PWS_JAR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../agentspaces-pws/target/agentspaces-pws-0.7.0-exec.jar")
        });
    assert!(
        jar.exists(),
        "build the PWS first (mvn -q package -DskipTests in agentspaces-pws): {}",
        jar.display()
    );
    let dir = std::env::temp_dir().join(format!("aspace-pws-interop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let address = dir.join("pws.json");
    let child = Command::new("java")
        .arg("-jar")
        .arg(&jar)
        .arg(format!("--pws.directory={}", dir.join("home").display()))
        .arg(format!("--pws.address-file={}", address.display()))
        .arg("--pws.http.port=0")
        .arg(format!("--pws.peer.port={}", free_port()))
        .arg("--pws.console.enabled=false")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("java runs");
    let pws = Pws { child, dir };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(text) = std::fs::read_to_string(&address)
            && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
        {
            return (pws, json);
        }
        assert!(
            Instant::now() < deadline,
            "the PWS wrote no address in 60 s"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs java and the PWS jar: cargo test -p agentspaces-bootstrap -- --ignored java"]
async fn java_pws_a_rust_peer_joins_home_by_id_through_the_beacon_document_alone() {
    let (pws, address) = start_pws();
    let url = address["url"].as_str().unwrap().to_owned();
    let home = address["home"].as_str().unwrap().to_owned();
    let token = std::fs::read_to_string(pws.dir.join("home/token"))
        .unwrap()
        .trim()
        .to_owned();

    let identity = Identity::generate().unwrap();
    let rust_peer = identity.peer_id().to_owned();
    let mut config = PeerConfig::new(identity, GroupSpec::Join(home.clone()));
    config.dialers = default_dialers();
    config.dial_timeout = Duration::from_secs(3);
    let options = UrlOptions {
        allow_plain: true,
        allow_private: true,
        ..UrlOptions::default()
    };
    let locator: Arc<dyn BeaconLocator> = Arc::new(
        UrlLocator::new(
            vec![format!("{url}/.well-known/agentspaces/beacon.json")],
            options,
        )
        .unwrap(),
    );
    config.bootstrap = Some(Bootstrap::new(
        BootstrapChain::new(vec![locator]),
        BeaconRequest::new("home", Some(home.clone()), "tcp"),
    ));
    assert!(config.seeds.is_empty());
    let peer = Peer::start(config)
        .await
        .expect("the Rust peer joins through the PWS's beacon");
    assert_eq!(format!("aspace://{}", peer.group_id()), home);

    let key = home.trim_start_matches("aspace://");
    let client = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let members = client
            .get(format!("{url}/pws/api/v1/groups/{key}/members"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if members.contains(&rust_peer) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the PWS never listed the Rust peer: {members}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = peer.close().await;
}
