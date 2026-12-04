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
//! A beacon document fetched over HTTP (Java `UrlLocator`): HTTPS by default, plain HTTP and
//! private addresses only when allowed, at most 64 KiB, a 3 s bound, at most two redirects on the
//! same host, signed documents only unless allowed, and an optional pinned signer.

use std::net::IpAddr;
use std::time::Duration;

use agentspaces::bootstrap::{
    BeaconHint, BeaconLocator, BeaconRequest, DEFAULT_TIMEOUT, LocateError, LocateFuture,
};

use crate::document::hint_from_document;

/// The guards (Java `UrlLocator.Options`).
#[derive(Debug, Clone)]
pub struct UrlOptions {
    /// `url-allow-plain`: permit `http://`.
    pub allow_plain: bool,
    /// `url-allow-hosts`: the hosts permitted, lower case; empty permits any.
    pub allow_hosts: Vec<String>,
    /// `url-allow-private`: permit loopback, link-local, site-local, and CGNAT targets.
    pub allow_private: bool,
    /// The most bytes read (64 KiB).
    pub max_bytes: usize,
    /// The bound on one request (3 s).
    pub timeout: Duration,
    /// `beacon-peer`: the PeerID that must have signed.
    pub pin: Option<String>,
    /// `url-allow-unsigned`.
    pub allow_unsigned: bool,
}

impl Default for UrlOptions {
    fn default() -> Self {
        Self {
            allow_plain: false,
            allow_hosts: Vec::new(),
            allow_private: false,
            max_bytes: agentspaces::wire::beacon::MAX_DOCUMENT_BYTES,
            timeout: DEFAULT_TIMEOUT,
            pin: None,
            allow_unsigned: false,
        }
    }
}

/// What [`UrlLocator::discover`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    /// The group's name in the document.
    pub name: String,
    /// `aspace://<id>`, verified against the founding.
    pub join: String,
    /// The PeerID that signed the document.
    pub signer: Option<String>,
}

/// Fetches beacon documents from one or more URLs.
#[derive(Debug, Clone)]
pub struct UrlLocator {
    urls: Vec<String>,
    options: UrlOptions,
    client: reqwest::Client,
}

impl UrlLocator {
    /// A locator over these URLs.
    pub fn new(urls: Vec<String>, options: UrlOptions) -> Result<Self, LocateError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(options.timeout)
            .build()
            .map_err(|e| LocateError::new(format!("an HTTP client: {e}")))?;
        Ok(Self {
            urls,
            options,
            client,
        })
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>, LocateError> {
        let mut current =
            reqwest::Url::parse(url).map_err(|e| LocateError::new(format!("{url}: {e}")))?;
        let first_host = current.host_str().unwrap_or_default().to_lowercase();
        for redirects in 0..=2 {
            self.check(&current).await?;
            let response = self
                .client
                .get(current.clone())
                .header("Accept", "application/json")
                .header("User-Agent", "agentspaces-bootstrap/1")
                .timeout(self.options.timeout)
                .send()
                .await
                .map_err(|e| LocateError::new(format!("GET {current}: {}", root_cause(&e))))?;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 307 | 308) {
                let location = response
                    .headers()
                    .get("Location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        LocateError::new(format!("GET {current}: {status} with no Location"))
                    })?;
                if redirects == 2 {
                    return Err(LocateError::new(format!(
                        "GET {url}: more than two redirects"
                    )));
                }
                let next = current
                    .join(location)
                    .map_err(|e| LocateError::new(format!("GET {current}: {e}")))?;
                if next.host_str().unwrap_or_default().to_lowercase() != first_host {
                    return Err(LocateError::new(format!(
                        "GET {current}: a redirect to another host ({next})"
                    )));
                }
                current = next;
                continue;
            }
            if status != 200 {
                return Err(LocateError::new(format!("GET {current}: HTTP {status}")));
            }
            let bytes = response
                .bytes()
                .await
                .map_err(|e| LocateError::new(format!("GET {current}: {e}")))?;
            if bytes.len() > self.options.max_bytes {
                return Err(LocateError::new(format!(
                    "GET {current}: over {} bytes",
                    self.options.max_bytes
                )));
            }
            return Ok(bytes.to_vec());
        }
        Err(LocateError::new(format!(
            "GET {url}: more than two redirects"
        )))
    }

    /// One URL's document as a hint, with every guard applied (what `dns-txt` and `dns-sd` follow
    /// a `url=` through).
    pub async fn fetch(
        &self,
        url: &str,
        request: &BeaconRequest,
    ) -> Result<BeaconHint, LocateError> {
        let bytes = self.get(url).await?;
        hint_from_document(
            &bytes,
            &format!("GET {url}"),
            request,
            self.options.allow_unsigned,
            self.options.pin.as_deref(),
        )
    }

    /// The group a beacon document serves, for a command given only the beacon's URL: the one
    /// named `name`, or the only one. The document must be signed (unless allowed otherwise) and
    /// the group must carry a signed founding, so a join by its id verifies.
    pub async fn discover(&self, url: &str, name: Option<&str>) -> Result<Discovered, LocateError> {
        let bytes = self.get(url).await?;
        let doc = agentspaces::wire::beacon::BeaconDocument::parse(&bytes)
            .map_err(|e| LocateError::new(format!("GET {url}: {e}")))?;
        if doc.signature.is_none() && !self.options.allow_unsigned {
            return Err(LocateError::new(format!(
                "GET {url}: the document is not signed"
            )));
        }
        let signer = agentspaces::wire::beacon::verify_document(&doc, self.options.pin.as_deref())
            .map_err(|e| LocateError::new(format!("GET {url}: {e}")))?;
        let group = agentspaces::wire::beacon::group_from_document(&doc, None, name)
            .map_err(|e| LocateError::new(format!("GET {url}: {e}")))?;
        let id = agentspaces::wire::beacon::verified_group_id(group, None).map_err(|e| {
            LocateError::new(format!(
                "GET {url}: the group {} has no signed founding to join by: {e}",
                group.name
            ))
        })?;
        Ok(Discovered {
            name: group.name.clone(),
            join: format!("aspace://{id}"),
            signer,
        })
    }

    async fn check(&self, url: &reqwest::Url) -> Result<(), LocateError> {
        match url.scheme() {
            "https" => {}
            "http" if self.options.allow_plain => {}
            scheme => {
                return Err(LocateError::new(format!(
                    "refusing {url}: only https{}",
                    if scheme == "http" {
                        " (set url-allow-plain for http)"
                    } else {
                        ""
                    }
                )));
            }
        }
        let host = url.host_str().unwrap_or_default().to_lowercase();
        if host.is_empty() {
            return Err(LocateError::new(format!("refusing {url}: no host")));
        }
        if !self.options.allow_hosts.is_empty() && !self.options.allow_hosts.contains(&host) {
            return Err(LocateError::new(format!(
                "refusing {url}: {host} is not in url-allow-hosts"
            )));
        }
        if !self.options.allow_private
            && is_private(&host, url.port_or_known_default().unwrap_or(443)).await
        {
            return Err(LocateError::new(format!(
                "refusing {url}: a private address (set url-allow-private)"
            )));
        }
        Ok(())
    }
}

fn root_cause(error: &dyn std::error::Error) -> String {
    let mut cause = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        cause = inner.to_string();
        source = inner.source();
    }
    cause
}

/// Whether any address of `host` is loopback, link-local, site-local, unspecified, CGNAT
/// (100.64/10), or unique-local (fc00::/7); a host that does not resolve is not (Java
/// `UrlLocator.isPrivate`).
pub async fn is_private(host: &str, port: u16) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addresses: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => match tokio::net::lookup_host((host, port)).await {
            Ok(list) => list.map(|a| a.ip()).collect(),
            Err(_) => return false,
        },
    };
    addresses.iter().any(|ip| match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] & 0xFFC0) == 0xFEC0
                || (s[0] & 0xFE00) == 0xFC00
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
    })
}

impl BeaconLocator for UrlLocator {
    fn name(&self) -> &str {
        "url"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        Box::pin(async move {
            let mut merged = BeaconHint::none();
            let mut evidence = Vec::new();
            let mut last_error = None;
            for url in &self.urls {
                let outcome = self.fetch(url, request).await;
                match outcome {
                    Ok(hint) => {
                        evidence.push(hint.evidence.clone());
                        merged.endpoints.extend(hint.endpoints);
                        if merged.founding.is_none() {
                            merged.founding = hint.founding;
                        }
                        if merged.group_id.is_none() {
                            merged.group_id = hint.group_id;
                        }
                        for (k, v) in hint.parameters {
                            merged.parameters.entry(k).or_insert(v);
                        }
                        if !hint.ttl.is_zero() {
                            merged.ttl = if merged.ttl.is_zero() {
                                hint.ttl
                            } else {
                                merged.ttl.min(hint.ttl)
                            };
                        }
                    }
                    Err(e) => {
                        evidence.push(e.0.clone());
                        last_error = Some(e);
                    }
                }
            }
            if merged.is_empty()
                && self.urls.len() == 1
                && let Some(error) = last_error
            {
                return Err(error);
            }
            for (i, e) in merged.endpoints.iter_mut().enumerate() {
                e.priority = i32::try_from(i).unwrap_or(i32::MAX);
            }
            merged.evidence = evidence.join("; ");
            Ok(merged)
        })
    }

    fn can_locate(&self) -> bool {
        !self.urls.is_empty()
    }
}
