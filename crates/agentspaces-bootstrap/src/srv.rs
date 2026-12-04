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
//! SRV records as endpoints (Java `SrvLocator`, `K8sLocator`): sorted by priority, and within a
//! priority drawn by weight as RFC 2782 orders them; a target of `.` (no service) dropped.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentspaces::bootstrap::{
    BeaconHint, BeaconLocator, BeaconRequest, Endpoint, LocateError, LocateFuture,
};

use crate::dns::{DnsResolver, Srv};

/// The endpoints the SRV records at `owner` name, under `scheme`.
pub(crate) async fn endpoints(
    resolver: &dyn DnsResolver,
    owner: &str,
    scheme: &str,
) -> Result<Vec<Endpoint>, LocateError> {
    let records = resolver.srv(owner).await?;
    Ok(order(records)
        .into_iter()
        .filter(|r| !r.target.is_empty() && r.target != ".")
        .enumerate()
        .map(|(i, r)| {
            Endpoint::new(
                scheme,
                format!("{}:{}", r.target, r.port),
                i32::try_from(i).unwrap_or(i32::MAX),
            )
        })
        .collect())
}

/// RFC 2782: ascending priority; within one, repeatedly draw a number up to the sum of the
/// remaining weights and take the first record whose running sum reaches it.
pub(crate) fn order(mut records: Vec<Srv>) -> Vec<Srv> {
    records.sort_by_key(|r| r.priority);
    let mut out = Vec::with_capacity(records.len());
    let mut rng = Rng::seeded();
    let mut start = 0;
    while start < records.len() {
        let priority = records[start].priority;
        let end = records[start..]
            .iter()
            .position(|r| r.priority != priority)
            .map_or(records.len(), |p| start + p);
        let mut group: Vec<Srv> = records[start..end].to_vec();
        while !group.is_empty() {
            let total: u64 = group.iter().map(|r| u64::from(r.weight)).sum();
            let pick = if total == 0 {
                0
            } else {
                let draw = rng.below(total + 1);
                let mut running = 0;
                group
                    .iter()
                    .position(|r| {
                        running += u64::from(r.weight);
                        running >= draw
                    })
                    .unwrap_or(0)
            };
            out.push(group.remove(pick));
        }
        start = end;
    }
    out
}

/// A small xorshift generator: the weighted draw needs spread, not secrecy.
struct Rng(u64);

impl Rng {
    fn seeded() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64);
        Rng(nanos | 1)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound.max(1)
    }
}

/// SRV records at an owner name the configuration gives (`dns-srv`).
#[derive(Debug, Clone)]
pub struct SrvLocator {
    resolver: Arc<dyn DnsResolver>,
    owner: String,
    scheme: Option<String>,
    name: &'static str,
}

impl SrvLocator {
    /// A locator over `owner`, its endpoints under `scheme` or the request's default.
    pub fn new(
        resolver: Arc<dyn DnsResolver>,
        owner: impl Into<String>,
        scheme: Option<String>,
    ) -> Self {
        Self {
            resolver,
            owner: owner.into().trim().to_owned(),
            scheme: scheme.filter(|s| !s.trim().is_empty()),
            name: "dns-srv",
        }
    }
}

impl BeaconLocator for SrvLocator {
    fn name(&self) -> &str {
        self.name
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        Box::pin(async move {
            let scheme = self.scheme.as_deref().unwrap_or(&request.default_scheme);
            let found = endpoints(&*self.resolver, &self.owner, scheme).await?;
            let count = found.len();
            Ok(BeaconHint::of(
                found,
                format!("SRV {} ({count})", self.owner),
            ))
        })
    }

    fn can_locate(&self) -> bool {
        !self.owner.is_empty()
    }
}

/// The SRV records Kubernetes publishes for a named port of a headless service
/// (`_<port>._<protocol>.<service>.<namespace>.svc.<cluster-domain>`), with no Kubernetes client.
#[derive(Debug, Clone)]
pub struct K8sLocator {
    inner: SrvLocator,
}

impl K8sLocator {
    /// A locator for `service` (namespace `default`, port `aspace`, `cluster.local`, `tcp` by
    /// default); `udp` without a scheme dials `dtls`.
    pub fn new(
        resolver: Arc<dyn DnsResolver>,
        service: &str,
        namespace: Option<&str>,
        port_name: Option<&str>,
        cluster_domain: Option<&str>,
        protocol: Option<&str>,
        scheme: Option<String>,
    ) -> Result<Self, LocateError> {
        let protocol = protocol.unwrap_or("tcp").trim().to_lowercase();
        if protocol != "tcp" && protocol != "udp" {
            return Err(LocateError::new(format!(
                "bootstrap.k8s.protocol must be 'tcp' or 'udp', not '{protocol}'"
            )));
        }
        let owner = format!(
            "_{}._{protocol}.{}.{}.svc.{}",
            port_name.unwrap_or("aspace"),
            service.trim(),
            namespace.unwrap_or("default"),
            cluster_domain.unwrap_or("cluster.local")
        );
        let scheme = scheme
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (protocol == "udp").then(|| "dtls".to_owned()));
        let mut inner = SrvLocator::new(resolver, owner, scheme);
        inner.name = "k8s";
        Ok(Self { inner })
    }
}

impl BeaconLocator for K8sLocator {
    fn name(&self) -> &str {
        "k8s"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        self.inner.locate(request)
    }
}

/// The default lifetime the DNS locators give their answers.
pub(crate) const DNS_TTL: Duration = agentspaces::bootstrap::DEFAULT_TTL;
