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
//! The TXT record `agentspaces.<domain>` (Java `TxtLocator`): its `url=` is a beacon document
//! the locator fetches with every URL guard, and its `id=` a group id claim.

use std::collections::BTreeMap;
use std::sync::Arc;

use agentspaces::bootstrap::{BeaconHint, BeaconLocator, BeaconRequest, LocateFuture};

use crate::dns::DnsResolver;
use crate::domain::DomainFinder;
use crate::srv::DNS_TTL;
use crate::url::UrlLocator;

/// Every character-string of every record, split at the first `=`, keys trimmed and lower-cased,
/// the first of a key kept (Java `TxtRecords.parse`).
pub(crate) fn parse(records: &[Vec<String>]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for string in records.iter().flatten() {
        if let Some(eq) = string.find('=').filter(|eq| *eq > 0) {
            out.entry(string[..eq].trim().to_lowercase())
                .or_insert_with(|| string[eq + 1..].trim().to_owned());
        }
    }
    out
}

/// The `dns-txt` locator.
#[derive(Debug, Clone)]
pub struct TxtLocator {
    resolver: Arc<dyn DnsResolver>,
    domains: DomainFinder,
    follower: UrlLocator,
}

impl TxtLocator {
    /// A locator under the domains `domains` finds, following `url=` through `follower`.
    pub fn new(
        resolver: Arc<dyn DnsResolver>,
        domains: DomainFinder,
        follower: UrlLocator,
    ) -> Self {
        Self {
            resolver,
            domains,
            follower,
        }
    }
}

impl BeaconLocator for TxtLocator {
    fn name(&self) -> &str {
        "dns-txt"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        Box::pin(async move {
            let domains = self.domains.domains();
            if domains.is_empty() {
                return Ok(BeaconHint::empty(format!(
                    "dns-txt: no domain (tried {})",
                    self.domains.tried()
                )));
            }
            let mut hint = BeaconHint::of(Vec::new(), String::new());
            let mut evidence = Vec::new();
            for domain in domains {
                let owner = format!("agentspaces.{domain}");
                let records = self.resolver.txt(&owner).await?;
                if records.is_empty() {
                    continue;
                }
                let fields = parse(&records);
                if hint.group_id.is_none() {
                    hint.group_id = fields
                        .get("id")
                        .and_then(|id| agentspaces::wire::ids::parse_group_id(id))
                        .map(str::to_owned);
                }
                evidence.push(format!("TXT {owner}"));
                if let Some(url) = fields.get("url") {
                    let fetched = self.follower.fetch(url, request).await?;
                    hint.endpoints.extend(fetched.endpoints);
                    if hint.founding.is_none() {
                        hint.founding = fetched.founding;
                    }
                    if hint.group_id.is_none() {
                        hint.group_id = fetched.group_id;
                    }
                    for (k, v) in fetched.parameters {
                        hint.parameters.entry(k).or_insert(v);
                    }
                    if !fetched.ttl.is_zero() {
                        hint.ttl = hint.ttl.min(fetched.ttl);
                    }
                    evidence.push(fetched.evidence);
                }
            }
            for (i, e) in hint.endpoints.iter_mut().enumerate() {
                e.priority = i32::try_from(i).unwrap_or(i32::MAX);
            }
            hint.ttl = hint.ttl.min(DNS_TTL);
            hint.evidence = if evidence.is_empty() {
                "no TXT record".to_owned()
            } else {
                evidence.join("; ")
            };
            Ok(hint)
        })
    }

    fn can_locate(&self) -> bool {
        true
    }
}
