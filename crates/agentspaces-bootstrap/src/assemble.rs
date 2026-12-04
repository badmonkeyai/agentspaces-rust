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
//! A chain from a fleet file's `bootstrap:` settings (Java `LocatorAssembly` and
//! `ChainComposer`): the locators `order` names (default [`DEFAULT_ORDER`]), each built only when
//! its key is set (`dns-sd` and `dns-txt` always), the configured seeds as the `seeds` locator,
//! the timeout, `first-wins`, name expansion, `accept-group-id-from`, and the re-ask policy.

use std::sync::Arc;

use agentspaces::bootstrap::{
    BeaconLocator, BootstrapChain, BootstrapSettings, DEFAULT_ORDER, DEFAULT_TIMEOUT, LocatePolicy,
    SeedsLocator,
};

use crate::dns::DnsResolver;
use crate::dnssd::DnsSdLocator;
use crate::document::DocumentLocator;
use crate::domain::DomainFinder;
use crate::srv::{K8sLocator, SrvLocator};
use crate::txt::TxtLocator;
use crate::url::{UrlLocator, UrlOptions};

/// Why settings do not make a chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("agentspaces.bootstrap: {0}")]
pub struct AssemblyError(pub String);

/// Builds the chain the settings describe, over `seeds` (as configured, `scheme://host:port` or
/// `host:port`) and `resolver`.
pub fn assemble(
    settings: &BootstrapSettings,
    seeds: &[String],
    resolver: Arc<dyn DnsResolver>,
) -> Result<BootstrapChain, AssemblyError> {
    let timeout = settings.timeout.unwrap_or(DEFAULT_TIMEOUT);
    let options = UrlOptions {
        allow_plain: settings.url_allow_plain.unwrap_or(false),
        allow_hosts: settings.url_allow_hosts.clone().unwrap_or_default(),
        allow_private: settings.url_allow_private.unwrap_or(false),
        timeout,
        pin: settings.beacon_peer.clone(),
        allow_unsigned: settings.url_allow_unsigned.unwrap_or(false),
        ..UrlOptions::default()
    };
    let follower = UrlLocator::new(Vec::new(), options.clone()).map_err(|e| AssemblyError(e.0))?;
    let domains = DomainFinder::from_setting(settings.domain.as_deref());
    let order: Vec<String> = match &settings.order {
        Some(order) if !order.is_empty() => order.iter().map(|n| n.trim().to_lowercase()).collect(),
        _ => DEFAULT_ORDER.iter().map(|s| (*s).to_owned()).collect(),
    };
    let mut locators: Vec<Arc<dyn BeaconLocator>> = Vec::new();
    for name in &order {
        match name.as_str() {
            "seeds" => locators.push(Arc::new(SeedsLocator::new(seeds.iter().cloned()))),
            "dns-sd" => locators.push(Arc::new(DnsSdLocator::new(
                Arc::clone(&resolver),
                domains.clone(),
                settings.dns_sd_any_group.unwrap_or(false),
                follower.clone(),
            ))),
            "dns-txt" => locators.push(Arc::new(TxtLocator::new(
                Arc::clone(&resolver),
                domains.clone(),
                follower.clone(),
            ))),
            "dns-srv" => {
                if let Some(owner) = settings.dns_srv.as_deref().filter(|o| !o.trim().is_empty()) {
                    locators.push(Arc::new(SrvLocator::new(
                        Arc::clone(&resolver),
                        owner,
                        settings.dns_srv_scheme.clone(),
                    )));
                }
            }
            "k8s" => {
                if let Some(k8s) = &settings.k8s
                    && let Some(service) = k8s.service.as_deref().filter(|s| !s.trim().is_empty())
                {
                    locators.push(Arc::new(
                        K8sLocator::new(
                            Arc::clone(&resolver),
                            service,
                            k8s.namespace.as_deref(),
                            k8s.port_name.as_deref(),
                            k8s.cluster_domain.as_deref(),
                            k8s.protocol.as_deref(),
                            settings.dns_srv_scheme.clone(),
                        )
                        .map_err(|e| AssemblyError(e.0))?,
                    ));
                }
            }
            "url" => {
                if let Some(urls) = settings.url.as_ref().filter(|u| !u.is_empty()) {
                    locators.push(Arc::new(
                        UrlLocator::new(urls.clone(), options.clone())
                            .map_err(|e| AssemblyError(e.0))?,
                    ));
                }
            }
            "document" => {
                if let Some(path) = settings
                    .document
                    .as_deref()
                    .filter(|p| !p.trim().is_empty())
                {
                    locators.push(Arc::new(DocumentLocator::new(
                        path.trim(),
                        settings.url_allow_unsigned.unwrap_or(false),
                        settings.beacon_peer.clone(),
                    )));
                }
            }
            "multicast" => {} // the peer's own multicast beacon supplies it, when it runs one
            other => {
                return Err(AssemblyError(format!(
                    "order names an unknown locator '{other}'; known: {}",
                    DEFAULT_ORDER.join(", ")
                )));
            }
        }
    }
    let accept: Vec<String> = settings
        .accept_group_id_from
        .clone()
        .unwrap_or_else(|| vec!["url".to_owned(), "document".to_owned()]);
    let insecure = settings.insecure_group_id.unwrap_or(false) || resolver.authenticated();
    for name in &accept {
        if !insecure && (name.starts_with("dns") || name == "k8s" || name == "multicast") {
            return Err(AssemblyError(format!(
                "accept-group-id-from names '{name}', an unauthenticated locator; set insecure-group-id to allow it"
            )));
        }
    }
    Ok(BootstrapChain::new(locators)
        .timeout(timeout)
        .first_wins(settings.first_wins.unwrap_or(false))
        .expand_names(settings.expand_names.unwrap_or(true))
        .accept_group_id_from(accept)
        .policy(LocatePolicy {
            min_interval: settings.refresh_min,
            max_interval: settings.refresh_max,
            require: settings.require.unwrap_or(false),
            trace: settings.trace.unwrap_or(false),
        }))
}
