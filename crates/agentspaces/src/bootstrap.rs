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
//! The bootstrap chain: how a peer finds where to dial (SPEC §10.0a; the Java `BeaconLocator`,
//! `BootstrapChain`, and `SeedsLocator` of `agentspaces-api` and `agentspaces-peering`, with Java as
//! the authority on behavior).
//!
//! A [`BeaconLocator`] answers a [`BeaconRequest`] with a [`BeaconHint`]: endpoints to dial, and
//! perhaps the group's id, its signed founding, parameters, and how long the answer holds. A
//! locator only suggests addresses: the peer dials them as it dials any stranger, so a wrong
//! answer can delay a join and cannot place a stranger in the group.
//!
//! The [`BootstrapChain`] asks its locators (all at once by default, or one at a time until one
//! names endpoints under `first_wins`), each bounded by the chain's timeout, and merges the answers
//! as Java's `BootstrapChain.merge` does: endpoints in locator order, each locator's sorted by
//! priority, deduplicated on `transport://address` and renumbered; the first founding; a group id
//! claimed only by a locator named in `accept_group_id_from` when the request carries none; the
//! parameters first seen; the shortest non-zero TTL. The [`SeedsLocator`] turns the configured
//! seed list into a locator, so the seeds sit in the chain like any other.
//!
//! [`LocatePolicy`] carries the re-ask pacing a peer applies (30 s and 10 min by default; a hint's
//! TTL clamped between them sets when the peer asks again) and the `require` and `trace` switches.
//! The locators that read the network (a beacon URL, a beacon document, DNS, Kubernetes,
//! multicast) live in the `agentspaces-bootstrap` crate.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentspaces_wire::seed::Seed;

/// A boxed future, as a locator returns one.
pub type LocateFuture<'a> = Pin<Box<dyn Future<Output = Result<BeaconHint, LocateError>> + Send + 'a>>;

/// The default lifetime of an answer that names none (Java `BeaconHint.DEFAULT_TTL`).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);

/// The default per-locator bound (Java's `bootstrap.timeout`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

/// The re-ask floor and ceiling a peer applies when the policy names none (Java `PeerNode`
/// `LOCATE_MIN_INTERVAL_MILLIS` and `LOCATE_MAX_INTERVAL_MILLIS`).
pub const DEFAULT_MIN_INTERVAL: Duration = Duration::from_secs(30);
/// See [`DEFAULT_MIN_INTERVAL`].
pub const DEFAULT_MAX_INTERVAL: Duration = Duration::from_secs(600);

/// The locator names a chain built from settings knows, in their default order.
pub const DEFAULT_ORDER: [&str; 8] = [
    "seeds", "dns-sd", "dns-txt", "dns-srv", "k8s", "url", "document", "multicast",
];

/// What a peer asks a locator (Java `BeaconRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconRequest {
    /// The group's configured name, or its id when it has none.
    pub group_name: String,
    /// The group's id (the bare multibase value), when the peer knows it.
    pub group_id: Option<String>,
    /// The scheme an endpoint with none takes.
    pub default_scheme: String,
    /// The schemes this peer can dial.
    pub schemes: Vec<String>,
}

impl BeaconRequest {
    /// A request for `group_name`, by id when known, defaulting to `default_scheme`.
    pub fn new(group_name: impl Into<String>, group_id: Option<String>, default_scheme: impl Into<String>) -> Self {
        let default_scheme = default_scheme.into();
        let group_id = group_id.map(|id| id.strip_prefix("aspace://").map(str::to_owned).unwrap_or(id));
        let mut group_name = group_name.into();
        if group_name.trim().is_empty() {
            group_name = group_id.clone().unwrap_or_default();
        }
        Self {
            group_name,
            group_id,
            schemes: vec![default_scheme.clone()],
            default_scheme,
        }
    }
}

/// One endpoint a locator names: a transport, an address (`host:port`), and a priority (lower
/// first).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// The transport scheme (`tcp`, `tls`).
    pub transport: String,
    /// `host:port`, an IPv6 host in brackets.
    pub address: String,
    /// Lower is dialed first.
    pub priority: i32,
}

impl Endpoint {
    /// An endpoint.
    pub fn new(transport: impl Into<String>, address: impl Into<String>, priority: i32) -> Self {
        Self {
            transport: transport.into(),
            address: address.into(),
            priority,
        }
    }

    /// `transport://address`, the key the chain deduplicates on.
    pub fn key(&self) -> String {
        format!("{}://{}", self.transport, self.address)
    }

    /// The endpoint as a seed to dial, or `None` when its address does not parse.
    pub fn seed(&self) -> Option<Seed> {
        agentspaces_wire::seed::parse_seed(&self.key(), &self.transport).ok()
    }
}

/// A locator's answer (Java `BeaconHint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconHint {
    /// Where to dial, in priority order.
    pub endpoints: Vec<Endpoint>,
    /// The group id the locator believes the group has (bare multibase), if any.
    pub group_id: Option<String>,
    /// The group's signed founding advertisement (CBOR), if the locator holds one.
    pub founding: Option<Vec<u8>>,
    /// Free parameters (`beacon`, `wire.*`, `multicast`, `invite`, a beacon document's own).
    pub parameters: BTreeMap<String, String>,
    /// How long the answer holds; zero means "no claim".
    pub ttl: Duration,
    /// What produced it, for the log.
    pub evidence: String,
}

impl BeaconHint {
    /// The empty answer: nothing to dial, no founding, TTL zero, evidence `none`.
    pub fn none() -> Self {
        Self {
            endpoints: Vec::new(),
            group_id: None,
            founding: None,
            parameters: BTreeMap::new(),
            ttl: Duration::ZERO,
            evidence: "none".to_owned(),
        }
    }

    /// Endpoints with the default TTL.
    pub fn of(endpoints: Vec<Endpoint>, evidence: impl Into<String>) -> Self {
        Self {
            endpoints,
            ttl: DEFAULT_TTL,
            evidence: evidence.into(),
            ..Self::none()
        }
    }

    /// An empty answer with evidence saying why.
    pub fn empty(evidence: impl Into<String>) -> Self {
        Self {
            evidence: evidence.into(),
            ..Self::none()
        }
    }

    /// No endpoints and no founding.
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.founding.is_none()
    }

    /// The endpoints as seeds to dial, those that parse.
    pub fn seeds(&self) -> Vec<Seed> {
        self.endpoints.iter().filter_map(Endpoint::seed).collect()
    }
}

/// Why a locator could not try (an answer of nothing is [`BeaconHint::none`], not an error).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LocateError(pub String);

impl LocateError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// One way of finding where to dial (Java `BeaconLocator`).
pub trait BeaconLocator: Send + Sync + fmt::Debug {
    /// The name the chain's `order`, its trace, and `accept_group_id_from` use.
    fn name(&self) -> &str;

    /// Answers a request: [`BeaconHint::none`] when the locator has nothing, an error only when
    /// it could not try.
    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a>;

    /// Whether this locator serves the named group (default every group).
    fn applies_to(&self, _group_name: &str) -> bool {
        true
    }

    /// Whether the locator has anything configured to ask (default yes).
    fn can_locate(&self) -> bool {
        true
    }
}

/// The re-ask pacing and the startup switches a peer applies to a chain's answers (Java
/// `LocatePolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocatePolicy {
    /// The re-ask floor (default [`DEFAULT_MIN_INTERVAL`]).
    pub min_interval: Option<Duration>,
    /// The re-ask ceiling (default [`DEFAULT_MAX_INTERVAL`]).
    pub max_interval: Option<Duration>,
    /// The first locate at join must answer something, or the join fails naming the trace.
    pub require: bool,
    /// Every locate is logged at INFO with each locator's evidence.
    pub trace: bool,
}

impl LocatePolicy {
    /// The floor in force.
    pub fn min(&self) -> Duration {
        self.min_interval.unwrap_or(DEFAULT_MIN_INTERVAL)
    }

    /// The ceiling in force, never below the floor.
    pub fn max(&self) -> Duration {
        self.max_interval.unwrap_or(DEFAULT_MAX_INTERVAL).max(self.min())
    }

    /// When an answer given now with `ttl` goes stale: the TTL (the floor when zero) clamped
    /// between the floor and the ceiling (Java `PeerNode.locate`).
    pub fn expiry(&self, now: Instant, ttl: Duration) -> Instant {
        now + self.stale_after(ttl)
    }

    /// How long an answer with `ttl` holds before a re-ask: the TTL (the floor when zero)
    /// clamped between the floor and the ceiling.
    pub fn stale_after(&self, ttl: Duration) -> Duration {
        let ttl = if ttl.is_zero() { self.min() } else { ttl };
        ttl.clamp(self.min(), self.max())
    }
}

/// One locator's part in a locate, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The locator.
    pub locator: String,
    /// How long it took.
    pub millis: u128,
    /// How many endpoints it named.
    pub endpoints: usize,
    /// Its evidence.
    pub evidence: String,
    /// Why it failed, if it did.
    pub error: Option<String>,
}

impl fmt::Display for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} ms {} endpoint(s)", self.locator, self.millis, self.endpoints)?;
        if let Some(error) = &self.error {
            write!(f, " error: {error}")?;
        }
        Ok(())
    }
}

/// The configured seeds as a locator (Java `SeedsLocator`): a seed with `://` keeps its scheme,
/// a bare `host:port` takes the request's default; the priority is the seed's index; the answer
/// holds 365 days.
#[derive(Debug, Clone, Default)]
pub struct SeedsLocator {
    seeds: Vec<String>,
}

impl SeedsLocator {
    /// A locator over these seeds (`scheme://host:port` or `host:port`).
    pub fn new(seeds: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            seeds: seeds.into_iter().map(Into::into).collect(),
        }
    }

    /// The locator name.
    pub const NAME: &'static str = "seeds";
}

impl BeaconLocator for SeedsLocator {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        let mut endpoints = Vec::new();
        for (index, seed) in self.seeds.iter().enumerate() {
            let seed = seed.trim();
            if seed.is_empty() {
                continue;
            }
            let (transport, address) = match seed.find("://") {
                Some(at) if at > 0 => (&seed[..at], &seed[at + 3..]),
                _ => (request.default_scheme.as_str(), seed),
            };
            endpoints.push(Endpoint::new(transport, address, i32::try_from(index).unwrap_or(i32::MAX)));
        }
        let hint = BeaconHint {
            evidence: format!("seeds[{}]", endpoints.len()),
            ttl: Duration::from_secs(365 * 24 * 3600),
            endpoints,
            ..BeaconHint::none()
        };
        Box::pin(async move { Ok(hint) })
    }

    fn can_locate(&self) -> bool {
        self.seeds.iter().any(|seed| !seed.trim().is_empty())
    }
}

/// Asks its locators and merges their answers (Java `BootstrapChain`).
#[derive(Debug, Clone)]
pub struct BootstrapChain {
    locators: Vec<Arc<dyn BeaconLocator>>,
    first_wins: bool,
    timeout: Duration,
    accept_group_id_from: HashSet<String>,
    expand_names: bool,
    policy: LocatePolicy,
    last_trace: Arc<Mutex<Vec<Trace>>>,
}

impl BootstrapChain {
    /// A chain over `locators` with Java's builder defaults: all asked at once, 3 s each, a group
    /// id accepted from `url` only, names expanded, the default policy.
    pub fn new(locators: Vec<Arc<dyn BeaconLocator>>) -> Self {
        Self {
            locators,
            first_wins: false,
            timeout: DEFAULT_TIMEOUT,
            accept_group_id_from: HashSet::from(["url".to_owned()]),
            expand_names: true,
            policy: LocatePolicy::default(),
            last_trace: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Asks one at a time and stops at the first answer with endpoints.
    pub fn first_wins(mut self, value: bool) -> Self {
        self.first_wins = value;
        self
    }

    /// The bound on each locator.
    pub fn timeout(mut self, value: Duration) -> Self {
        self.timeout = value;
        self
    }

    /// The locators whose group id claim the chain honors when a request carries none.
    pub fn accept_group_id_from(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.accept_group_id_from = names.into_iter().map(Into::into).collect();
        self
    }

    /// Whether a host name in the merged answer is expanded to one endpoint per address.
    pub fn expand_names(mut self, value: bool) -> Self {
        self.expand_names = value;
        self
    }

    /// The pacing and switches the peer applies.
    pub fn policy(mut self, value: LocatePolicy) -> Self {
        self.policy = value;
        self
    }

    /// The policy.
    pub fn locate_policy(&self) -> LocatePolicy {
        self.policy
    }

    /// The locators, in order.
    pub fn locators(&self) -> &[Arc<dyn BeaconLocator>] {
        &self.locators
    }

    /// Whether any locator has something to ask.
    pub fn can_locate(&self) -> bool {
        self.locators.iter().any(|l| l.can_locate())
    }

    /// Whether the only locator is the configured seeds, which a re-ask would not change.
    pub fn seeds_only(&self) -> bool {
        self.locators.iter().all(|l| l.name() == SeedsLocator::NAME)
    }

    /// The locators by name, `" (nothing configured)"` after those that cannot locate.
    pub fn describe(&self) -> String {
        if self.locators.is_empty() {
            return "an empty chain".to_owned();
        }
        self.locators
            .iter()
            .map(|l| {
                if l.can_locate() {
                    l.name().to_owned()
                } else {
                    format!("{} (nothing configured)", l.name())
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The trace of the last locate.
    pub fn last_trace(&self) -> Vec<Trace> {
        self.last_trace.lock().map(|t| t.clone()).unwrap_or_default()
    }

    /// Asks the locators that serve the group and merges their answers.
    pub async fn locate(&self, request: &BeaconRequest) -> BeaconHint {
        let asked: Vec<Arc<dyn BeaconLocator>> = self
            .locators
            .iter()
            .filter(|l| l.applies_to(&request.group_name))
            .cloned()
            .collect();
        let mut answers = Vec::new();
        let mut traces = Vec::new();
        if self.first_wins {
            for locator in asked {
                let (hint, trace) = self.ask(locator, request.clone()).await;
                traces.push(trace);
                if let Some(hint) = hint {
                    let stop = !hint.endpoints.is_empty();
                    answers.push((traces.last().map(|t| t.locator.clone()).unwrap_or_default(), hint));
                    if stop {
                        break;
                    }
                }
            }
        } else {
            let handles: Vec<_> = asked
                .into_iter()
                .map(|locator| {
                    let request = request.clone();
                    let this = self.clone();
                    tokio::spawn(async move { this.ask(locator, request).await })
                })
                .collect();
            for handle in handles {
                if let Ok((hint, trace)) = handle.await {
                    let name = trace.locator.clone();
                    traces.push(trace);
                    if let Some(hint) = hint {
                        answers.push((name, hint));
                    }
                }
            }
        }
        if let Ok(mut last) = self.last_trace.lock() {
            *last = traces;
        }
        let merged = self.merge(request, answers);
        if self.expand_names && !merged.endpoints.is_empty() {
            expand(merged).await
        } else {
            merged
        }
    }

    async fn ask(&self, locator: Arc<dyn BeaconLocator>, request: BeaconRequest) -> (Option<BeaconHint>, Trace) {
        let started = Instant::now();
        let name = locator.name().to_owned();
        let outcome = tokio::time::timeout(self.timeout, locator.locate(&request)).await;
        let millis = started.elapsed().as_millis();
        match outcome {
            Ok(Ok(hint)) => {
                let trace = Trace {
                    locator: name,
                    millis,
                    endpoints: hint.endpoints.len(),
                    evidence: hint.evidence.clone(),
                    error: None,
                };
                (Some(hint), trace)
            }
            Ok(Err(error)) => (None, Trace { locator: name, millis, endpoints: 0, evidence: String::new(), error: Some(error.0) }),
            Err(_) => (
                None,
                Trace {
                    locator: name,
                    millis,
                    endpoints: 0,
                    evidence: String::new(),
                    error: Some(format!("timeout after {} ms", self.timeout.as_millis())),
                },
            ),
        }
    }

    fn merge(&self, request: &BeaconRequest, answers: Vec<(String, BeaconHint)>) -> BeaconHint {
        let mut group_id = request.group_id.clone();
        let mut endpoints: Vec<Endpoint> = Vec::new();
        let mut seen = HashSet::new();
        let mut founding = None;
        let mut parameters = BTreeMap::new();
        let mut ttl: Option<Duration> = None;
        let mut evidence = Vec::new();
        let claim_open = request.group_id.is_none();
        for (name, hint) in answers {
            if hint.is_empty() {
                continue;
            }
            let mut own = hint.endpoints.clone();
            own.sort_by_key(|e| e.priority);
            for endpoint in own {
                if seen.insert(endpoint.key()) {
                    endpoints.push(endpoint);
                }
            }
            if founding.is_none() {
                founding = hint.founding.clone();
            }
            if claim_open && group_id.is_none() && self.accept_group_id_from.contains(&name) {
                group_id = hint.group_id.clone();
            }
            for (k, v) in hint.parameters {
                parameters.entry(k).or_insert(v);
            }
            if !hint.ttl.is_zero() {
                ttl = Some(ttl.map_or(hint.ttl, |t| t.min(hint.ttl)));
            }
            evidence.push(format!("{name}: {}", hint.evidence));
        }
        if endpoints.is_empty() && founding.is_none() {
            return BeaconHint::none();
        }
        for (index, endpoint) in endpoints.iter_mut().enumerate() {
            endpoint.priority = i32::try_from(index).unwrap_or(i32::MAX);
        }
        BeaconHint {
            endpoints,
            group_id,
            founding,
            parameters,
            ttl: ttl.unwrap_or(DEFAULT_TTL),
            evidence: evidence.join("; "),
        }
    }
}

/// One endpoint per address of each host name, in resolver order, deduplicated and renumbered
/// (Java `DnsExpansion.expand`); a literal or a name that does not resolve stays as it is.
pub async fn expand(hint: BeaconHint) -> BeaconHint {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for endpoint in &hint.endpoints {
        for address in expand_address(&endpoint.address).await {
            let candidate = Endpoint::new(endpoint.transport.clone(), address, 0);
            if seen.insert(candidate.key()) {
                out.push(candidate);
            }
        }
    }
    for (index, endpoint) in out.iter_mut().enumerate() {
        endpoint.priority = i32::try_from(index).unwrap_or(i32::MAX);
    }
    BeaconHint { endpoints: out, ..hint }
}

async fn expand_address(address: &str) -> Vec<String> {
    let Ok((host, port)) = agentspaces_wire::seed::seed_address(address) else {
        return vec![address.to_owned()];
    };
    if host.is_empty() || host.contains(':') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return vec![address.to_owned()];
    }
    match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addresses) => {
            let list: Vec<String> = addresses
                .map(|a| match a.ip() {
                    std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                    std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
                })
                .collect();
            if list.is_empty() { vec![address.to_owned()] } else { list }
        }
        Err(_) => vec![address.to_owned()],
    }
}

/// A chain and the request a peer asks it with: what [`PeerConfig::bootstrap`] carries.
///
/// [`PeerConfig::bootstrap`]: crate::peer::PeerConfig::bootstrap
#[derive(Debug, Clone)]
pub struct Bootstrap {
    /// The chain.
    pub chain: Arc<BootstrapChain>,
    /// The request.
    pub request: BeaconRequest,
}

impl Bootstrap {
    /// A chain asked with this request.
    pub fn new(chain: BootstrapChain, request: BeaconRequest) -> Self {
        Self {
            chain: Arc::new(chain),
            request,
        }
    }

    /// One locate, logged as Java's `PeerNode.locate` logs it: at INFO for the join, when the
    /// policy traces, or when nothing answered; at DEBUG otherwise.
    pub async fn locate(&self, joining: bool) -> BeaconHint {
        let hint = self.chain.locate(&self.request).await;
        let trace = self
            .chain
            .last_trace()
            .iter()
            .map(|t| format!("; {t}"))
            .collect::<String>();
        let endpoints = hint.endpoints.iter().map(Endpoint::key).collect::<Vec<_>>().join(", ");
        let phase = if joining { "join" } else { "re-ask" };
        if joining || self.chain.locate_policy().trace || hint.is_empty() {
            tracing::info!("bootstrap {} ({phase}): {} [{endpoints}]{trace}", self.request.group_name, hint.evidence);
        } else {
            tracing::debug!("bootstrap {} ({phase}): {} [{endpoints}]{trace}", self.request.group_name, hint.evidence);
        }
        hint
    }

    /// The trace of the last locate, joined for an error message.
    pub fn trace_text(&self) -> String {
        self.chain.last_trace().iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A locator with a fixed answer, a delay, or an error.
    #[derive(Debug)]
    struct Fixed {
        name: &'static str,
        answer: Result<BeaconHint, LocateError>,
        delay: Duration,
    }

    impl BeaconLocator for Fixed {
        fn name(&self) -> &str {
            self.name
        }

        fn locate<'a>(&'a self, _request: &'a BeaconRequest) -> LocateFuture<'a> {
            Box::pin(async move {
                tokio::time::sleep(self.delay).await;
                self.answer.clone()
            })
        }
    }

    fn fixed(name: &'static str, hint: BeaconHint) -> Arc<dyn BeaconLocator> {
        Arc::new(Fixed { name, answer: Ok(hint), delay: Duration::ZERO })
    }

    fn request() -> BeaconRequest {
        BeaconRequest::new("research", None, "tls")
    }

    #[tokio::test]
    async fn the_merge_keeps_locator_order_sorts_each_by_priority_dedupes_and_renumbers() {
        let mut url = BeaconHint::of(
            vec![Endpoint::new("tls", "b:1", 5), Endpoint::new("tls", "a:1", 1)],
            "GET x",
        );
        url.group_id = Some("zUrl".into());
        url.founding = Some(vec![1, 2, 3]);
        url.ttl = Duration::from_secs(60);
        url.parameters.insert("beacon".into(), "first".into());
        let mut dns = BeaconHint::of(vec![Endpoint::new("tls", "a:1", 0), Endpoint::new("tcp", "c:1", 0)], "TXT");
        dns.group_id = Some("zDns".into());
        dns.founding = Some(vec![9]);
        dns.parameters.insert("beacon".into(), "second".into());
        let chain = BootstrapChain::new(vec![fixed("url", url), fixed("dns-txt", dns)]).expand_names(false);

        let hint = chain.locate(&request()).await;
        let keys: Vec<String> = hint.endpoints.iter().map(Endpoint::key).collect();
        assert_eq!(keys, ["tls://a:1", "tls://b:1", "tcp://c:1"]);
        assert_eq!(hint.endpoints.iter().map(|e| e.priority).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(hint.founding, Some(vec![1, 2, 3]), "the first founding wins");
        assert_eq!(hint.group_id.as_deref(), Some("zUrl"), "a claim from url is accepted");
        assert_eq!(hint.parameters["beacon"], "first");
        assert_eq!(hint.ttl, Duration::from_secs(60), "the shortest non-zero TTL");
        assert_eq!(hint.evidence, "url: GET x; dns-txt: TXT");
    }

    #[tokio::test]
    async fn a_claim_from_an_unaccepted_locator_or_against_a_known_id_is_ignored() {
        let mut dns = BeaconHint::of(vec![Endpoint::new("tls", "a:1", 0)], "TXT");
        dns.group_id = Some("zDns".into());
        let chain = BootstrapChain::new(vec![fixed("dns-txt", dns.clone())]).expand_names(false);
        assert_eq!(chain.locate(&request()).await.group_id, None);

        let mut url = dns;
        url.group_id = Some("zClaimed".into());
        let chain = BootstrapChain::new(vec![fixed("url", url)]).expand_names(false);
        let known = BeaconRequest::new("research", Some("aspace://zKnown".into()), "tls");
        assert_eq!(chain.locate(&known).await.group_id.as_deref(), Some("zKnown"));
    }

    #[tokio::test]
    async fn first_wins_stops_at_endpoints_and_a_founding_alone_does_not_stop_it() {
        let mut founding_only = BeaconHint::empty("doc");
        founding_only.founding = Some(vec![7]);
        let chain = BootstrapChain::new(vec![
            fixed("document", founding_only),
            fixed("url", BeaconHint::of(vec![Endpoint::new("tls", "a:1", 0)], "GET")),
            fixed("dns-txt", BeaconHint::of(vec![Endpoint::new("tls", "z:1", 0)], "TXT")),
        ])
        .first_wins(true)
        .expand_names(false);
        let hint = chain.locate(&request()).await;
        assert_eq!(hint.endpoints.len(), 1);
        assert_eq!(hint.founding, Some(vec![7]));
        assert_eq!(chain.last_trace().len(), 2, "dns-txt is never asked");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_or_failing_locator_is_traced_and_contributes_nothing() {
        let chain = BootstrapChain::new(vec![
            Arc::new(Fixed { name: "url", answer: Ok(BeaconHint::of(vec![Endpoint::new("tls", "a:1", 0)], "x")), delay: Duration::from_secs(10) }),
            Arc::new(Fixed { name: "dns-txt", answer: Err(LocateError::new("no resolver")), delay: Duration::ZERO }),
            fixed("seeds", BeaconHint::of(vec![Endpoint::new("tls", "s:1", 0)], "seeds[1]")),
        ])
        .expand_names(false);
        let hint = chain.locate(&request()).await;
        assert_eq!(hint.endpoints.iter().map(Endpoint::key).collect::<Vec<_>>(), ["tls://s:1"]);
        let trace = chain.last_trace();
        assert_eq!(trace[0].error.as_deref(), Some("timeout after 3000 ms"));
        assert_eq!(trace[1].error.as_deref(), Some("no resolver"));
        assert!(trace[2].error.is_none());
        assert!(trace[0].to_string().starts_with("url "));
    }

    #[tokio::test]
    async fn seeds_take_their_scheme_or_the_default_and_their_index_as_priority() {
        let locator = SeedsLocator::new(["tcp://h:1", " ", "g:2"]);
        let hint = locator.locate(&request()).await.unwrap();
        assert_eq!(hint.endpoints, [Endpoint::new("tcp", "h:1", 0), Endpoint::new("tls", "g:2", 2)]);
        assert_eq!(hint.ttl, Duration::from_secs(365 * 24 * 3600));
        assert!(!SeedsLocator::new([" "]).can_locate());
        let chain = BootstrapChain::new(vec![Arc::new(locator)]);
        assert!(chain.seeds_only());
        assert_eq!(BootstrapChain::new(vec![]).describe(), "an empty chain");
    }

    #[test]
    fn the_policy_clamps_a_ttl_between_its_floor_and_ceiling() {
        let policy = LocatePolicy::default();
        assert_eq!(policy.stale_after(Duration::ZERO), Duration::from_secs(30));
        assert_eq!(policy.stale_after(Duration::from_secs(5)), Duration::from_secs(30));
        assert_eq!(policy.stale_after(Duration::from_secs(300)), Duration::from_secs(300));
        assert_eq!(policy.stale_after(Duration::from_secs(9999)), Duration::from_secs(600));
        let odd = LocatePolicy { min_interval: Some(Duration::from_secs(90)), max_interval: Some(Duration::from_secs(60)), ..LocatePolicy::default() };
        assert_eq!(odd.max(), Duration::from_secs(90), "the ceiling never below the floor");
    }

    #[tokio::test]
    async fn a_literal_stays_and_a_name_expands_to_its_addresses() {
        let hint = expand(BeaconHint::of(
            vec![Endpoint::new("tcp", "127.0.0.1:7", 0), Endpoint::new("tcp", "localhost:8", 0), Endpoint::new("tcp", "[::1]:9", 0)],
            "x",
        ))
        .await;
        let keys: Vec<String> = hint.endpoints.iter().map(Endpoint::key).collect();
        assert_eq!(keys[0], "tcp://127.0.0.1:7");
        assert!(keys.iter().any(|k| k.ends_with(":8") && !k.contains("localhost")), "{keys:?}");
        assert!(keys.contains(&"tcp://[::1]:9".to_owned()));
    }
}

/// The `bootstrap:` block of a fleet file, fleet-wide or per group (Java `BootstrapSettings`,
/// the same keys): which locators a chain asks and how. Every key is optional; a group's set keys
/// win over the fleet's ([`BootstrapSettings::overlay`]), and `k8s` is taken as a whole. The
/// `agentspaces-bootstrap` crate assembles a chain from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootstrapSettings {
    /// `domain`: domains, `auto` for the host's search list (the default), or empty for none.
    pub domain: Option<Vec<String>>,
    /// `order`: the locators, by name, in the order asked (default [`DEFAULT_ORDER`]).
    pub order: Option<Vec<String>>,
    /// `first-wins`.
    pub first_wins: Option<bool>,
    /// `timeout`, per locator (default 3 s).
    pub timeout: Option<Duration>,
    /// `refresh-min`, the re-ask floor.
    pub refresh_min: Option<Duration>,
    /// `refresh-max`, the re-ask ceiling.
    pub refresh_max: Option<Duration>,
    /// `accept-group-id-from` (default `url`, `document`).
    pub accept_group_id_from: Option<Vec<String>>,
    /// `insecure-group-id`.
    pub insecure_group_id: Option<bool>,
    /// `beacon-peer`: the PeerID that must have signed a document.
    pub beacon_peer: Option<String>,
    /// `url`: beacon document URLs.
    pub url: Option<Vec<String>>,
    /// `url-allow-plain`.
    pub url_allow_plain: Option<bool>,
    /// `url-allow-hosts`.
    pub url_allow_hosts: Option<Vec<String>>,
    /// `url-allow-private`.
    pub url_allow_private: Option<bool>,
    /// `url-allow-unsigned`.
    pub url_allow_unsigned: Option<bool>,
    /// `expand-names` (default true).
    pub expand_names: Option<bool>,
    /// `require`.
    pub require: Option<bool>,
    /// `trace`.
    pub trace: Option<bool>,
    /// `dns-srv`: the SRV owner name.
    pub dns_srv: Option<String>,
    /// `dns-srv-scheme`.
    pub dns_srv_scheme: Option<String>,
    /// `dns-sd-any-group`.
    pub dns_sd_any_group: Option<bool>,
    /// `document`: a beacon document file.
    pub document: Option<String>,
    /// `k8s`: the headless service to read SRV records of.
    pub k8s: Option<K8sSettings>,
}

/// The `k8s` block (Java `BootstrapSettings.K8s`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct K8sSettings {
    /// `service`; the locator is built only when it is set.
    pub service: Option<String>,
    /// `namespace` (default `default`).
    pub namespace: Option<String>,
    /// `port-name` (default `aspace`).
    pub port_name: Option<String>,
    /// `cluster-domain` (default `cluster.local`).
    pub cluster_domain: Option<String>,
    /// `protocol`, `tcp` or `udp` (default `tcp`).
    pub protocol: Option<String>,
}

impl BootstrapSettings {
    /// Whether no key is set.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// `group` over `self`: each key the group sets wins (Java `BootstrapSettings.merged`).
    pub fn overlay(&self, group: &BootstrapSettings) -> BootstrapSettings {
        macro_rules! pick {
            ($($f:ident),*) => { BootstrapSettings { $($f: group.$f.clone().or_else(|| self.$f.clone()),)* } };
        }
        pick!(domain, order, first_wins, timeout, refresh_min, refresh_max, accept_group_id_from, insecure_group_id,
              beacon_peer, url, url_allow_plain, url_allow_hosts, url_allow_private, url_allow_unsigned, expand_names,
              require, trace, dns_srv, dns_srv_scheme, dns_sd_any_group, document, k8s)
    }

    /// Adds a beacon URL as `ASPACE_BEACON` and `--beacon` do: asked after the configured seeds,
    /// and, as the developer named it, allowed over plain HTTP when it is `http://` and allowed to
    /// a private address.
    pub fn with_beacon(mut self, url: &str) -> BootstrapSettings {
        let url = url.trim().to_owned();
        if url.starts_with("http://") {
            self.url_allow_plain = Some(true);
        }
        self.url_allow_private = Some(true);
        let mut urls = self.url.take().unwrap_or_default();
        if !urls.contains(&url) {
            urls.push(url);
        }
        self.url = Some(urls);
        self
    }

    /// Reads a `bootstrap:` mapping (keys compared without dashes or case, as the fleet file's).
    pub fn from_json(value: &serde_json::Value) -> Result<BootstrapSettings, String> {
        let Some(map) = value.as_object() else {
            return Err("bootstrap is not a mapping".to_owned());
        };
        let mut out = BootstrapSettings::default();
        for (key, value) in map {
            let normal: String = key.chars().filter(|c| *c != '-' && *c != '_').collect::<String>().to_lowercase();
            let fail = |what: &str| format!("bootstrap.{key} {what}");
            match normal.as_str() {
                "domain" => out.domain = Some(names(value)),
                "order" => out.order = Some(names(value).iter().map(|n| n.to_lowercase()).collect()),
                "firstwins" => out.first_wins = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "timeout" => out.timeout = Some(duration(value).ok_or_else(|| fail("is not a duration (3s, PT3S, or millis)"))?),
                "refreshmin" => out.refresh_min = Some(duration(value).ok_or_else(|| fail("is not a duration"))?),
                "refreshmax" => out.refresh_max = Some(duration(value).ok_or_else(|| fail("is not a duration"))?),
                "acceptgroupidfrom" => out.accept_group_id_from = Some(names(value).iter().map(|n| n.to_lowercase()).collect()),
                "insecuregroupid" => out.insecure_group_id = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "beaconpeer" => out.beacon_peer = text(value),
                "url" => out.url = Some(names(value)),
                "urlallowplain" => out.url_allow_plain = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "urlallowhosts" => out.url_allow_hosts = Some(names(value).iter().map(|n| n.to_lowercase()).collect()),
                "urlallowprivate" => out.url_allow_private = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "urlallowunsigned" => out.url_allow_unsigned = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "expandnames" => out.expand_names = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "require" => out.require = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "trace" => out.trace = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "dnssrv" => out.dns_srv = text(value),
                "dnssrvscheme" => out.dns_srv_scheme = text(value),
                "dnssdanygroup" => out.dns_sd_any_group = Some(boolean(value).ok_or_else(|| fail("is not true or false"))?),
                "document" => out.document = text(value),
                "k8s" => {
                    let Some(k8s) = value.as_object() else {
                        return Err(fail("is not a mapping"));
                    };
                    let mut settings = K8sSettings::default();
                    for (key, value) in k8s {
                        let normal: String = key.chars().filter(|c| *c != '-' && *c != '_').collect::<String>().to_lowercase();
                        match normal.as_str() {
                            "service" => settings.service = text(value),
                            "namespace" => settings.namespace = text(value),
                            "portname" => settings.port_name = text(value),
                            "clusterdomain" => settings.cluster_domain = text(value),
                            "protocol" => settings.protocol = text(value),
                            _ => return Err(format!("bootstrap.k8s.{key} is not a key this peer reads")),
                        }
                    }
                    out.k8s = Some(settings);
                }
                _ => return Err(format!("bootstrap.{key} is not a key this peer reads; known: domain, order, first-wins, \
                    timeout, refresh-min, refresh-max, accept-group-id-from, insecure-group-id, beacon-peer, url, \
                    url-allow-plain, url-allow-hosts, url-allow-private, url-allow-unsigned, expand-names, require, \
                    trace, dns-srv, dns-srv-scheme, dns-sd-any-group, document, k8s")),
            }
        }
        Ok(out)
    }
}

fn text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A list, or a scalar split on commas and white space (Java splits `url` on `[,\s]+`).
fn names(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Array(items) => items.iter().filter_map(text).collect(),
        serde_json::Value::String(s) => s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

fn boolean(value: &serde_json::Value) -> Option<bool> {
    match value {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `3s`, `500ms`, `2m`, `PT3S` (ISO-8601 seconds or minutes), or a bare number of milliseconds.
fn duration(value: &serde_json::Value) -> Option<Duration> {
    if let Some(n) = value.as_u64() {
        return Some(Duration::from_millis(n));
    }
    let s = value.as_str()?.trim().to_lowercase();
    if let Some(iso) = s.strip_prefix("pt") {
        let (number, unit) = iso.split_at(iso.len().checked_sub(1)?);
        let n: f64 = number.parse().ok()?;
        return match unit {
            "s" => Some(Duration::from_secs_f64(n)),
            "m" => Some(Duration::from_secs_f64(n * 60.0)),
            "h" => Some(Duration::from_secs_f64(n * 3600.0)),
            _ => None,
        };
    }
    for (suffix, factor) in [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)] {
        if let Some(number) = s.strip_suffix(suffix)
            && let Ok(n) = number.trim().parse::<f64>()
        {
            return Some(Duration::from_secs_f64(n * factor));
        }
    }
    s.parse::<u64>().ok().map(Duration::from_millis)
}
