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
//! The chain a resolved configuration asks for: [`bootstrap_for`] assembles it from
//! [`Config::bootstrap`] over the configured seeds and the system resolver, with the request the
//! group names, so `aspace`, `spacewalk`, and the Rust harness set
//! [`PeerConfig::bootstrap`](agentspaces::peer::PeerConfig::bootstrap) the same way.

use std::sync::Arc;

use agentspaces::bootstrap::{BeaconRequest, Bootstrap};
use agentspaces::config::Config;
use agentspaces::group::Profile;

use crate::assemble::{AssemblyError, assemble};
use crate::dns::{DnsResolver, HickoryResolver, InMemoryResolver};

/// The chain `config` asks for, or `None` when it sets no bootstrap: the seeds alone then.
pub fn bootstrap_for(config: &Config) -> Result<Option<Bootstrap>, AssemblyError> {
    let Some(settings) = &config.bootstrap else {
        return Ok(None);
    };
    let resolver: Arc<dyn DnsResolver> = match HickoryResolver::system() {
        Ok(resolver) => Arc::new(resolver),
        Err(error) => {
            tracing::warn!(%error, "agentspaces: no system resolver; the DNS locators find nothing");
            Arc::new(InMemoryResolver::new())
        }
    };
    let seeds: Vec<String> = config
        .settings
        .seeds
        .iter()
        .map(ToString::to_string)
        .collect();
    let chain = assemble(settings, &seeds, resolver)?;
    let default_scheme = match config.settings.profile {
        Profile::DevLocal => "tcp",
        _ => "tls",
    };
    let group_id = config.settings.group.group_id();
    let name = config
        .group_name
        .clone()
        .or_else(|| group_id.clone())
        .unwrap_or_default();
    let mut request = BeaconRequest::new(name, group_id, default_scheme);
    request.schemes = vec!["tcp".to_owned(), "tls".to_owned()];
    Ok(Some(Bootstrap::new(chain, request)))
}
