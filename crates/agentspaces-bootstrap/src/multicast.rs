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
//! The multicast beacon (Java `MulticastBeacon` and `MulticastLocator`): members on one LAN segment
//! find each other with no configuration. Each sends its signed self-advertisement (the CBOR of
//! `PeerNode.SignedPeerAd`, the datagram Java sends, byte for byte) to the group address, 1, 2,
//! 10, then 20 intervals apart and round again; each verifies the datagrams it hears, keeps the
//! endpoints of the members of its own group, and answers the `multicast` locator from them.
//! Sealed datagrams (Java's `seal`, off by default) are not read here.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentspaces::bootstrap::{BeaconHint, BeaconLocator, BeaconRequest, Endpoint, LocateFuture};
use agentspaces::peer::Peer;
use agentspaces::wire::ads;
use agentspaces::wire::cbor::Value;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// Java's default group address.
pub const DEFAULT_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 42, 99), 7787);
/// Java's default first interval.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
/// The largest datagram either way.
pub const MAX_DATAGRAM: usize = 65_507;
/// The send schedule, in first intervals, wrapping (Java `MulticastBeacon` retry table).
const SCHEDULE: [u32; 4] = [1, 2, 10, 20];

#[derive(Debug, Clone)]
struct Learned {
    endpoints: Vec<Endpoint>,
    expires: Instant,
}

type Table = Arc<Mutex<HashMap<String, Learned>>>;

/// A running beacon: it sends this peer's advertisement and learns the group's members'.
#[derive(Debug)]
pub struct MulticastBeacon {
    learned: Table,
    group_id: String,
    tasks: Vec<JoinHandle<()>>,
    /// Datagrams heard and kept, for tests and the log.
    pub heard: Arc<std::sync::atomic::AtomicU64>,
    senders: Vec<Arc<UdpSocket>>,
    address: SocketAddrV4,
    own: Arc<Mutex<Option<String>>>,
}

impl Drop for MulticastBeacon {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl MulticastBeacon {
    /// Starts sending `peer`'s advertisement to `group` and listening there, every `interval`
    /// on the schedule.
    pub async fn start(peer: Peer, group: SocketAddrV4, interval: Duration) -> std::io::Result<Self> {
        Self::start_on(peer, group, interval, &[Ipv4Addr::UNSPECIFIED]).await
    }

    /// [`MulticastBeacon::start`] on these interfaces (`0.0.0.0` is the system's choice): it joins
    /// the group and sends on each, as Java joins on every interface that is up.
    pub async fn start_on(peer: Peer, group: SocketAddrV4, interval: Duration, interfaces: &[Ipv4Addr]) -> std::io::Result<Self> {
        let mut beacon = Self::listen_on(peer.group_id(), Some(peer.peer_id()), group, interval, interfaces)?;
        beacon.announce(peer, interval);
        Ok(beacon)
    }

    /// Announces `peer` on the schedule, for a beacon started with [`MulticastBeacon::listen`]
    /// before the peer joined (Java announces at once after a join).
    pub fn announce(&mut self, peer: Peer, interval: Duration) {
        let senders: Vec<Arc<UdpSocket>> = self.senders.clone();
        let group = self.address;
        *self.own.lock().unwrap() = Some(peer.peer_id().to_owned());
        self.tasks.push(tokio::spawn(async move {
            let mut position = 0;
            loop {
                if let Ok(datagram) = peer.signed_self_ad().await
                    && datagram.len() <= MAX_DATAGRAM
                {
                    for socket in &senders {
                        let _ = socket.send_to(&datagram, SocketAddr::V4(group)).await;
                    }
                }
                tokio::time::sleep(interval * SCHEDULE[position % SCHEDULE.len()]).await;
                position += 1;
            }
        }));
    }

    /// Listens for the members of `group_id` at `group` without announcing: what a joiner runs
    /// before its peer exists, so its chain's `multicast` locator can answer.
    pub fn listen(group_id: &str, own: Option<&str>, group: SocketAddrV4, interval: Duration) -> std::io::Result<Self> {
        Self::listen_on(group_id, own, group, interval, &[Ipv4Addr::UNSPECIFIED])
    }

    /// [`MulticastBeacon::listen`] on these interfaces.
    pub fn listen_on(
        group_id: &str,
        own: Option<&str>,
        group: SocketAddrV4,
        interval: Duration,
        interfaces: &[Ipv4Addr],
    ) -> std::io::Result<Self> {
        let interfaces: Vec<Ipv4Addr> = if interfaces.is_empty() { vec![Ipv4Addr::UNSPECIFIED] } else { interfaces.to_vec() };
        let socket = Arc::new(bind(group, &interfaces)?);
        let senders = interfaces.iter().map(|i| sender(*i).map(Arc::new)).collect::<std::io::Result<Vec<_>>>()?;
        let learned: Table = Arc::new(Mutex::new(HashMap::new()));
        let heard = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let group_id = agentspaces::wire::ids::parse_group_id(group_id).unwrap_or(group_id).to_owned();
        let own = Arc::new(Mutex::new(own.map(str::to_owned)));
        let keep = interval.mul_f64(1.5 * f64::from(SCHEDULE[3]));
        let receiver = {
            let own = Arc::clone(&own);
            let socket = Arc::clone(&socket);
            let learned = Arc::clone(&learned);
            let heard = Arc::clone(&heard);
            let group_id = group_id.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM + 1];
                loop {
                    let Ok((n, _from)) = socket.recv_from(&mut buffer).await else { continue };
                    if n > MAX_DATAGRAM {
                        continue;
                    }
                    let Some((ad, issuer)) = ads::verify_signed_peer_ad(&buffer[..n]) else { continue };
                    let in_group = ad.get("group").and_then(Value::as_str).is_some_and(|g| g == group_id);
                    if own.lock().unwrap().as_deref() == Some(issuer.as_str()) || !in_group {
                        continue;
                    }
                    let endpoints = endpoints_of(&ad);
                    learned.lock().unwrap().insert(issuer, Learned { endpoints, expires: Instant::now() + keep });
                    heard.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
        };
        Ok(Self { learned, group_id, tasks: vec![receiver], heard, senders, address: group, own })
    }

    /// The `multicast` locator over what this beacon learned.
    pub fn locator(&self) -> MulticastLocator {
        MulticastLocator { learned: Arc::clone(&self.learned), group_id: self.group_id.clone() }
    }
}

fn endpoints_of(ad: &agentspaces::wire::cbor::Map) -> Vec<Endpoint> {
    let mut out: Vec<Endpoint> = ad
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let e = e.as_map()?;
            let transport = e.get("transport").and_then(Value::as_str)?.to_owned();
            let address = e.get("address").and_then(Value::as_str)?.to_owned();
            let priority = e.get("priority").and_then(Value::as_i64).unwrap_or(0);
            Some(Endpoint::new(transport, address, i32::try_from(priority).unwrap_or(0)))
        })
        .collect();
    out.sort_by_key(|e| e.priority);
    out
}

/// The receiving socket: the group's port, address reuse, joined on each interface.
fn bind(group: SocketAddrV4, interfaces: &[Ipv4Addr]) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, group.port())).into())?;
    for interface in interfaces {
        socket.join_multicast_v4(group.ip(), interface)?;
    }
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// A sending socket on one interface: multicast TTL 1 (this segment only), loopback on.
fn sender(interface: Ipv4Addr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_multicast_loop_v4(true)?;
    if !interface.is_unspecified() {
        socket.set_multicast_if_v4(&interface)?;
    }
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// The endpoints a multicast beacon heard from the group's members (Java `MulticastLocator`).
#[derive(Debug, Clone)]
pub struct MulticastLocator {
    learned: Table,
    group_id: String,
}

impl BeaconLocator for MulticastLocator {
    fn name(&self) -> &str {
        "multicast"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        let now = Instant::now();
        let answer = match request.group_id.as_deref() {
            Some(id) if id == self.group_id => {
                let table = self.learned.lock().unwrap();
                let live: Vec<&Learned> = table.values().filter(|l| l.expires > now).collect();
                let mut endpoints: Vec<Endpoint> = live.iter().flat_map(|l| l.endpoints.clone()).collect();
                for (i, e) in endpoints.iter_mut().enumerate() {
                    e.priority = i32::try_from(i).unwrap_or(i32::MAX);
                }
                let shortest = live.iter().map(|l| l.expires - now).min().filter(|d| !d.is_zero());
                let mut hint = BeaconHint::of(endpoints, format!("beacon datagrams from {} peer(s)", live.len()));
                hint.ttl = shortest.unwrap_or(Duration::from_secs(30 * 60));
                hint
            }
            _ => BeaconHint::none(),
        };
        Box::pin(async move { Ok(answer) })
    }
}
