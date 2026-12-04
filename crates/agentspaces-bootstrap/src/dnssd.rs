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
//! DNS-SD (RFC 6763) under the network domain (Java `DnsSdLocator`): the PTR records at
//! `_agentspaces._tcp.<domain>` name instances; each instance's TXT gives `group`, `id`,
//! `scheme`, and `url`, and its SRV records the endpoints.

use std::sync::Arc;

use agentspaces::bootstrap::{BeaconHint, BeaconLocator, BeaconRequest, LocateFuture};

use crate::dns::DnsResolver;
use crate::domain::DomainFinder;
use crate::srv::{DNS_TTL, endpoints};
use crate::txt::parse;
use crate::url::UrlLocator;

/// The `dns-sd` locator.
#[derive(Debug, Clone)]
pub struct DnsSdLocator {
    resolver: Arc<dyn DnsResolver>,
    domains: DomainFinder,
    any_group: bool,
    follower: UrlLocator,
}

impl DnsSdLocator {
    /// A locator under the domains `domains` finds; with `any_group`, an instance of another
    /// group is taken too.
    pub fn new(
        resolver: Arc<dyn DnsResolver>,
        domains: DomainFinder,
        any_group: bool,
        follower: UrlLocator,
    ) -> Self {
        Self {
            resolver,
            domains,
            any_group,
            follower,
        }
    }
}

impl BeaconLocator for DnsSdLocator {
    fn name(&self) -> &str {
        "dns-sd"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        Box::pin(async move {
            let domains = self.domains.domains();
            if domains.is_empty() {
                return Ok(BeaconHint::empty(format!(
                    "dns-sd: no domain (tried {})",
                    self.domains.tried()
                )));
            }
            let mut hint = BeaconHint::of(Vec::new(), String::new());
            let mut evidence = Vec::new();
            for domain in domains {
                let browse = format!("_agentspaces._tcp.{domain}");
                for instance in self.resolver.ptr(&browse).await? {
                    let fields = parse(&self.resolver.txt(&instance).await?);
                    if let Some(group) = fields.get("group")
                        && !self.any_group
                        && !group.eq_ignore_ascii_case(&request.group_name)
                    {
                        evidence.push(format!("{instance} skipped (group {group})"));
                        continue;
                    }
                    let scheme = fields
                        .get("scheme")
                        .cloned()
                        .unwrap_or_else(|| request.default_scheme.clone());
                    let found = endpoints(&*self.resolver, &instance, &scheme).await?;
                    evidence.push(format!("{instance} ({} SRV)", found.len()));
                    hint.endpoints.extend(found);
                    if hint.group_id.is_none() {
                        hint.group_id = fields
                            .get("id")
                            .and_then(|id| agentspaces::wire::ids::parse_group_id(id))
                            .map(str::to_owned);
                    }
                    for (k, v) in &fields {
                        if k != "group" && k != "id" {
                            hint.parameters
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    if let Some(url) = fields.get("url") {
                        let fetched = self.follower.fetch(url, request).await?;
                        hint.endpoints.extend(fetched.endpoints);
                        if hint.founding.is_none() {
                            hint.founding = fetched.founding;
                        }
                        for (k, v) in fetched.parameters {
                            hint.parameters.entry(k).or_insert(v);
                        }
                    }
                }
            }
            for (i, e) in hint.endpoints.iter_mut().enumerate() {
                e.priority = i32::try_from(i).unwrap_or(i32::MAX);
            }
            hint.ttl = DNS_TTL;
            hint.evidence = if evidence.is_empty() {
                "no DNS-SD instance".to_owned()
            } else {
                evidence.join("; ")
            };
            Ok(hint)
        })
    }
}
