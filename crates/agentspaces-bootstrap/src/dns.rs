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
//! DNS lookups behind one small interface (Java `DnsResolver`): the network resolver reads the
//! system configuration through `hickory-resolver`, and [`InMemoryResolver`] answers tests.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use agentspaces::bootstrap::LocateError;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::{RData, RecordType};

/// A boxed future of a lookup.
pub type Lookup<'a, T> = Pin<Box<dyn Future<Output = Result<T, LocateError>> + Send + 'a>>;

/// One SRV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// Lower first.
    pub priority: u16,
    /// Relative weight within a priority.
    pub weight: u16,
    /// The port.
    pub port: u16,
    /// The target host, without a trailing dot; `""` or `.` means no service.
    pub target: String,
}

/// The lookups the locators make. A name with no records answers an empty list; an error means
/// the lookup could not be made.
pub trait DnsResolver: Send + Sync + fmt::Debug {
    /// The TXT records at `name`, each as its character-strings.
    fn txt<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Vec<String>>>;
    /// The SRV records at `name`.
    fn srv<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Srv>>;
    /// The PTR targets at `name`, without trailing dots.
    fn ptr<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<String>>;
    /// Whether its answers are authenticated (DNSSEC); the plain resolver's are not.
    fn authenticated(&self) -> bool {
        false
    }
}

/// The system resolver (`/etc/resolv.conf` on Unix), through `hickory-resolver`.
#[derive(Clone)]
pub struct HickoryResolver {
    inner: Arc<TokioResolver>,
}

impl fmt::Debug for HickoryResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HickoryResolver")
    }
}

impl HickoryResolver {
    /// The resolver the system configuration names.
    pub fn system() -> Result<Self, LocateError> {
        let resolver = TokioResolver::builder_tokio()
            .and_then(|b| b.build())
            .map_err(|e| LocateError::new(format!("no system resolver: {e}")))?;
        Ok(Self {
            inner: Arc::new(resolver),
        })
    }

    async fn records(&self, name: &str, kind: RecordType) -> Result<Vec<RData>, LocateError> {
        match self.inner.lookup(fqdn(name), kind).await {
            Ok(lookup) => Ok(lookup.answers().iter().map(|r| r.data.clone()).collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(LocateError::new(format!("{kind} {name}: {e}"))),
        }
    }
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

fn bare(name: &str) -> String {
    name.trim_end_matches('.').to_owned()
}

impl DnsResolver for HickoryResolver {
    fn txt<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Vec<String>>> {
        Box::pin(async move {
            Ok(self
                .records(name, RecordType::TXT)
                .await?
                .into_iter()
                .filter_map(|data| match data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|s| String::from_utf8_lossy(s).into_owned())
                            .collect(),
                    ),
                    _ => None,
                })
                .collect())
        })
    }

    fn srv<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Srv>> {
        Box::pin(async move {
            Ok(self
                .records(name, RecordType::SRV)
                .await?
                .into_iter()
                .filter_map(|data| match data {
                    RData::SRV(srv) => Some(Srv {
                        priority: srv.priority,
                        weight: srv.weight,
                        port: srv.port,
                        target: bare(&srv.target.to_string()),
                    }),
                    _ => None,
                })
                .collect())
        })
    }

    fn ptr<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<String>> {
        Box::pin(async move {
            Ok(self
                .records(name, RecordType::PTR)
                .await?
                .into_iter()
                .filter_map(|data| match data {
                    RData::PTR(ptr) => Some(bare(&ptr.0.to_string())),
                    _ => None,
                })
                .collect())
        })
    }
}

/// Answers from tables, for tests (Java `InMemoryDnsResolver`).
#[derive(Debug, Clone, Default)]
pub struct InMemoryResolver {
    txt: HashMap<String, Vec<Vec<String>>>,
    srv: HashMap<String, Vec<Srv>>,
    ptr: HashMap<String, Vec<String>>,
}

impl InMemoryResolver {
    /// An empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a TXT record of these character-strings at `name`.
    pub fn with_txt(mut self, name: &str, strings: &[&str]) -> Self {
        self.txt
            .entry(bare(name))
            .or_default()
            .push(strings.iter().map(|s| (*s).to_owned()).collect());
        self
    }

    /// Adds an SRV record at `name`.
    pub fn with_srv(
        mut self,
        name: &str,
        priority: u16,
        weight: u16,
        port: u16,
        target: &str,
    ) -> Self {
        self.srv.entry(bare(name)).or_default().push(Srv {
            priority,
            weight,
            port,
            target: bare(target),
        });
        self
    }

    /// Adds a PTR record at `name`.
    pub fn with_ptr(mut self, name: &str, target: &str) -> Self {
        self.ptr.entry(bare(name)).or_default().push(bare(target));
        self
    }
}

impl DnsResolver for InMemoryResolver {
    fn txt<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Vec<String>>> {
        let found = self.txt.get(&bare(name)).cloned().unwrap_or_default();
        Box::pin(async move { Ok(found) })
    }

    fn srv<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<Srv>> {
        let found = self.srv.get(&bare(name)).cloned().unwrap_or_default();
        Box::pin(async move { Ok(found) })
    }

    fn ptr<'a>(&'a self, name: &'a str) -> Lookup<'a, Vec<String>> {
        let found = self.ptr.get(&bare(name)).cloned().unwrap_or_default();
        Box::pin(async move { Ok(found) })
    }
}
