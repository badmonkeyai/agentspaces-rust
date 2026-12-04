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
//! Members on one LAN segment find each other by multicast (Java `MulticastBeacon` and
//! `MulticastLocator`): a hub announces its signed self-advertisement; a joiner with no seed
//! listens first, its chain's `multicast` locator answers once the hub's datagram arrives, the
//! join re-asks until it does, and the joiner links to the hub.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agentspaces::bootstrap::{BeaconLocator, BeaconRequest, Bootstrap, BootstrapChain};
use agentspaces::group::GroupSpec;
use agentspaces::peer::{ListenerSpec, Peer, PeerConfig, default_dialers};
use agentspaces::wire::identity::Identity;
use agentspaces::wire::ids;
use agentspaces_bootstrap::MulticastBeacon;

const FOUNDING: &str = "multicast-test-group";

#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_with_no_seed_finds_the_hub_by_its_datagram() {
    let port = std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let address = SocketAddrV4::new(Ipv4Addr::new(239, 255, 42, 99), port);
    let interval = Duration::from_millis(200);

    let mut hub_config = PeerConfig::new(Identity::generate().unwrap(), GroupSpec::FoundingText(FOUNDING.to_owned()));
    hub_config = hub_config.listen_on(ListenerSpec::tcp("127.0.0.1:0"));
    let hub = Peer::start(hub_config).await.expect("the hub starts");
    // Loopback: the machines this runs on may refuse multicast on their default interface (macOS
    // asks for the Local Network permission first); one host's peers meet on lo0 all the same.
    let lo = [Ipv4Addr::LOCALHOST];
    let _announcing = MulticastBeacon::start_on(hub.clone(), address, interval, &lo).await.expect("the hub's beacon");

    let group_id = ids::group_id_from_founding(FOUNDING.as_bytes());
    let listening = MulticastBeacon::listen_on(&group_id, None, address, interval, &lo).expect("the joiner's beacon");
    let locator: Arc<dyn BeaconLocator> = Arc::new(listening.locator());
    let identity = Identity::generate().unwrap();
    let id = identity.peer_id().to_owned();
    let mut config = PeerConfig::new(identity, GroupSpec::FoundingText(FOUNDING.to_owned()));
    config.dialers = default_dialers();
    config.join_timeout = Duration::from_secs(15);
    config.bootstrap = Some(Bootstrap::new(
        BootstrapChain::new(vec![locator]).expand_names(false),
        BeaconRequest::new(FOUNDING, Some(group_id), "tcp"),
    ));
    let started = Instant::now();
    let joiner = Peer::start(config).await.expect("the joiner finds the hub by multicast");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !hub.linked_members().await.contains(&id) {
        assert!(Instant::now() < deadline, "the hub never linked the joiner");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("[measure] joined by multicast in {} ms; datagrams heard {}", started.elapsed().as_millis(),
        listening.heard.load(std::sync::atomic::Ordering::Relaxed));
    let _ = joiner.close().await;
    let _ = hub.close().await;
}
