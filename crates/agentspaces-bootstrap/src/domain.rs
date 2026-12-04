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
//! The network domains the DNS locators look under (Java `DomainFinder`): the configured ones,
//! then, in `auto` mode, `AGENTSPACES_DOMAIN` (split on commas and white space), then the
//! `search` and `domain` lines of `/etc/resolv.conf`. Each is trimmed, lower-cased, and stripped
//! of a trailing dot; `local` and `localdomain` are dropped; the first of duplicates is kept.

use std::path::{Path, PathBuf};

/// Finds the domains.
#[derive(Debug, Clone)]
pub struct DomainFinder {
    configured: Vec<String>,
    auto: bool,
    resolv_conf: PathBuf,
    env: Option<String>,
}

impl DomainFinder {
    /// The host's domains (`domain: auto`, the default).
    pub fn auto() -> Self {
        Self {
            configured: Vec::new(),
            auto: true,
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            env: std::env::var("AGENTSPACES_DOMAIN").ok(),
        }
    }

    /// These domains only.
    pub fn of(domains: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            configured: domains.into_iter().map(Into::into).collect(),
            auto: false,
            ..Self::auto()
        }
    }

    /// No domain (`domain: []`).
    pub fn none() -> Self {
        Self::of(Vec::<String>::new())
    }

    /// From a `domain` setting: exactly `[auto]` is auto; otherwise the named domains, blanks and
    /// `auto` dropped (Java `LocatorAssembly`).
    pub fn from_setting(domain: Option<&[String]>) -> Self {
        match domain {
            None => Self::auto(),
            Some([only]) if only.trim().eq_ignore_ascii_case("auto") => Self::auto(),
            Some(list) => Self::of(
                list.iter()
                    .filter(|d| !d.trim().is_empty() && !d.trim().eq_ignore_ascii_case("auto"))
                    .cloned(),
            ),
        }
    }

    /// Reads another resolv.conf and environment value, for tests.
    pub fn with_sources(mut self, resolv_conf: impl AsRef<Path>, env: Option<&str>) -> Self {
        self.resolv_conf = resolv_conf.as_ref().to_path_buf();
        self.env = env.map(str::to_owned);
        self
    }

    /// The domains, in order.
    pub fn domains(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |raw: &str| {
            let d = raw.trim().to_lowercase();
            let d = d.trim_end_matches('.').to_owned();
            if !d.is_empty() && d != "local" && d != "localdomain" && !out.contains(&d) {
                out.push(d);
            }
        };
        for domain in &self.configured {
            add(domain);
        }
        if self.auto {
            if let Some(env) = &self.env {
                env.split(|c: char| c == ',' || c.is_whitespace())
                    .for_each(&mut add);
            }
            if let Ok(text) = std::fs::read_to_string(&self.resolv_conf) {
                for line in text.lines() {
                    let line = line.trim();
                    if let Some(rest) = line
                        .strip_prefix("search ")
                        .or_else(|| line.strip_prefix("domain "))
                    {
                        rest.split_whitespace().for_each(&mut add);
                    }
                }
            }
        }
        out
    }

    /// The sources looked at, for the evidence of an empty answer.
    pub fn tried(&self) -> String {
        let mut sources: Vec<String> = Vec::new();
        if !self.configured.is_empty() {
            sources.push("configured".to_owned());
        }
        if self.auto {
            sources.push("AGENTSPACES_DOMAIN".to_owned());
            let readable = std::fs::metadata(&self.resolv_conf).is_ok();
            sources.push(format!(
                "{}{}",
                self.resolv_conf.display(),
                if readable { "" } else { " (unreadable)" }
            ));
        }
        format!("[{}]", sources.join(", "))
    }
}
