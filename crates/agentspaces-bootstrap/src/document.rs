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
//! A beacon document read from a file (Java `StaticDocumentLocator`), and the reading of a beacon
//! document into a hint that it and the URL locator share (Java `UrlLocator.hint`).

use std::path::PathBuf;
use std::time::Duration;

use agentspaces::bootstrap::{
    BeaconHint, BeaconLocator, BeaconRequest, Endpoint, LocateError, LocateFuture,
};
use agentspaces::wire::beacon::{self, BeaconDocument};
use base64::Engine as _;

/// Reads a document into a hint: the signature checks first (an unsigned document only when
/// `allow_unsigned`; a signature that does not verify, or a signer other than `pin`, refused),
/// then the group (by id when the request carries one, else by name), its seeds sorted by
/// priority with a missing transport the request's default, its founding, its parameters, and a
/// group id claim. A document that lists no such group answers an empty hint saying so.
pub fn hint_from_document(
    bytes: &[u8],
    evidence: &str,
    request: &BeaconRequest,
    allow_unsigned: bool,
    pin: Option<&str>,
) -> Result<BeaconHint, LocateError> {
    let doc =
        BeaconDocument::parse(bytes).map_err(|e| LocateError::new(format!("{evidence}: {e}")))?;
    if doc.signature.is_none() && !allow_unsigned {
        return Err(LocateError::new(format!(
            "{evidence}: the document is not signed (set url-allow-unsigned to read it)"
        )));
    }
    let signer = beacon::verify_document(&doc, pin)
        .map_err(|e| LocateError::new(format!("{evidence}: {e}")))?;
    let Ok(group) =
        beacon::group_from_document(&doc, request.group_id.as_deref(), Some(&request.group_name))
    else {
        let wanted = request
            .group_id
            .clone()
            .unwrap_or_else(|| request.group_name.clone());
        return Ok(BeaconHint::empty(format!("{evidence}: no group {wanted}")));
    };
    let mut seeds: Vec<_> = group.seeds.iter().collect();
    seeds.sort_by_key(|s| s.priority);
    let endpoints: Vec<Endpoint> = seeds
        .iter()
        .filter_map(|s| {
            let address = s.address.as_deref().filter(|a| !a.is_empty())?;
            let transport = s
                .transport
                .as_deref()
                .filter(|t| !t.is_empty())
                .unwrap_or(&request.default_scheme);
            Some(Endpoint::new(transport.to_lowercase(), address, 0))
        })
        .enumerate()
        .map(|(i, mut e)| {
            e.priority = i32::try_from(i).unwrap_or(i32::MAX);
            e
        })
        .collect();
    let mut hint = BeaconHint::of(
        endpoints,
        format!("{evidence} ({}, {} seeds)", group.name, group.seeds.len()),
    );
    if let Some(founding) = group.founding.as_deref().filter(|f| !f.is_empty()) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(founding)
            .map_err(|e| {
                LocateError::new(format!(
                    "{evidence}: the founding of {} is not base64: {e}",
                    group.name
                ))
            })?;
        hint.founding = Some(bytes);
    }
    if let Some(wire) = &group.wire {
        for (k, v) in wire {
            if let Some(v) = v {
                hint.parameters
                    .entry(format!("wire.{k}"))
                    .or_insert_with(|| v.to_string());
            }
        }
    }
    if let Some(m) = &group.multicast {
        hint.parameters
            .entry("multicast".into())
            .or_insert_with(|| m.clone());
    }
    if let Some(parameters) = &group.parameters {
        for (k, v) in parameters {
            if let Some(v) = v {
                hint.parameters
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }
    }
    if let Some(invite) = &group.invite {
        hint.parameters
            .entry("invite".into())
            .or_insert_with(|| invite.clone());
    }
    if let Some(signer) = signer {
        hint.parameters.insert("beacon".into(), signer);
    }
    hint.group_id = group
        .id
        .as_deref()
        .and_then(agentspaces::wire::ids::parse_group_id)
        .map(str::to_owned);
    hint.ttl = if doc.ttl > 0 {
        Duration::from_secs(u64::try_from(doc.ttl).unwrap_or(0))
    } else {
        agentspaces::bootstrap::DEFAULT_TTL
    };
    Ok(hint)
}

/// A beacon document in a file, read at every locate (Java `StaticDocumentLocator`).
#[derive(Debug, Clone)]
pub struct DocumentLocator {
    path: PathBuf,
    allow_unsigned: bool,
    pin: Option<String>,
}

impl DocumentLocator {
    /// A locator over the file at `path`.
    pub fn new(path: impl Into<PathBuf>, allow_unsigned: bool, pin: Option<String>) -> Self {
        Self {
            path: path.into(),
            allow_unsigned,
            pin,
        }
    }
}

impl BeaconLocator for DocumentLocator {
    fn name(&self) -> &str {
        "document"
    }

    fn locate<'a>(&'a self, request: &'a BeaconRequest) -> LocateFuture<'a> {
        Box::pin(async move {
            let Ok(bytes) = tokio::fs::read(&self.path).await else {
                return Ok(BeaconHint::none());
            };
            hint_from_document(
                &bytes,
                &format!("file {}", self.path.display()),
                request,
                self.allow_unsigned,
                self.pin.as_deref(),
            )
        })
    }

    fn can_locate(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|m| m.is_file())
    }
}
