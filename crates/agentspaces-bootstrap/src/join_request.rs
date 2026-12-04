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

//! Asking a personal workspace to admit this peer to one of its invite groups.
//!
//! The peer posts its PeerID and public key to `<workspace>/pws/join/requests`; the workspace
//! answers with a request id and a verification code, the first six base32 characters of the
//! SHA-256 of the key (`ABC-DEF`). The owner compares the code they are shown with the one this
//! peer prints, and approves or denies. Polling `<workspace>/pws/join/requests/<id>` then gives
//! the credential the workspace issued for this PeerID, which
//! [`agentspaces::keystore::save_credential`] keeps and the peer presents when it joins.
//!
//! The workspace serves plain HTTP; a credential names one PeerID, so a stolen one admits no
//! other peer, and the code is what guards the owner against approving someone else's key.

use std::time::Duration;

use agentspaces::wire::identity::Identity;
use serde_json::{Value, json};

/// The path a workspace takes join requests on.
pub const REQUESTS_PATH: &str = "/pws/join/requests";
/// The most bytes read of an answer.
const MAX_ANSWER: usize = 64 * 1024;

/// What a join request failed on.
#[derive(Debug, thiserror::Error)]
pub enum JoinRequestError {
    /// The workspace's URL is not an `http://` or `https://` URL.
    #[error("{0}")]
    Url(String),
    /// The request did not reach the workspace, or its answer was not readable.
    #[error("{0}")]
    Http(String),
    /// The workspace refused the request.
    #[error("the workspace refused the request (HTTP {status}): {message}")]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The workspace's reason.
        message: String,
    },
    /// The workspace's code is not the one this peer's key gives: something between the two
    /// changed the key.
    #[error("the workspace shows code {theirs} but this peer's key gives {ours}; do not approve it")]
    Mismatch {
        /// What the workspace answered.
        theirs: String,
        /// What this peer computed.
        ours: String,
    },
    /// No outcome within the wait.
    #[error("no answer from the owner within {0:?}; the request stays pending, ask again later")]
    TimedOut(Duration),
}

/// A request the workspace holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The request's id.
    pub id: String,
    /// The verification code the owner sees.
    pub code: String,
    /// The group asked for (`aspace://<id>`).
    pub group: String,
}

/// How a request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Approved: the credential issued for this PeerID.
    Approved(String),
    /// Denied, with the owner's reason when they gave one.
    Denied(Option<String>),
    /// Any other end: revoked or expired, by name.
    Ended(String),
}

/// The verification code of a raw Ed25519 public key, as the workspace computes it: the SHA-256
/// of the key, its first four bytes in Crockford base32, the first six characters as `ABC-DEF`.
pub fn verification_code(raw_public_key: &[u8]) -> String {
    let digest = agentspaces::wire::pdt::sha256(raw_public_key);
    let text = agentspaces::wire::social::base32_encode(&digest[..4]);
    let code: String = text.chars().take(6).collect();
    format!("{}-{}", &code[..3], &code[3..])
}

/// A client for these requests: 10 s per request, no redirects followed.
pub fn http_client() -> Result<reqwest::Client, JoinRequestError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("agentspaces-join-request/1")
        .build()
        .map_err(|e| JoinRequestError::Http(e.to_string()))
}

/// The workspace's origin (`scheme://host:port`) from a URL the user gives.
pub fn workspace_origin(url: &str) -> Result<reqwest::Url, JoinRequestError> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|e| JoinRequestError::Url(format!("{url}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(JoinRequestError::Url(format!("a workspace URL is http:// or https://, not {url}")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(JoinRequestError::Url("a workspace URL carries no user or password".into()));
    }
    let mut origin = parsed.clone();
    origin.set_path("/");
    origin.set_query(None);
    origin.set_fragment(None);
    Ok(origin)
}

/// Posts a request to join `group` (`aspace://<id>` or the bare id) at the workspace `url`, as
/// `identity`, with a `name` and `note` the owner sees. Checks the code the workspace answers
/// against this key's.
pub async fn post(
    client: &reqwest::Client,
    url: &str,
    group: &str,
    identity: &Identity,
    name: &str,
    note: &str,
) -> Result<Pending, JoinRequestError> {
    let origin = workspace_origin(url)?;
    let group = group.trim();
    let group = if group.starts_with("aspace://") { group.to_owned() } else { format!("aspace://{group}") };
    let body = json!({
        "group": group,
        "peer": identity.peer_id(),
        "publicKey": agentspaces::wire::social::base64_encode(identity.public_raw()),
        "name": name,
        "note": note,
    });
    let target = origin.join(REQUESTS_PATH.trim_start_matches('/')).map_err(|e| JoinRequestError::Url(e.to_string()))?;
    let response = client
        .post(target.clone())
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| JoinRequestError::Http(format!("POST {target}: {e}")))?;
    let (status, answer) = read(response).await?;
    if status != 202 && status != 200 {
        return Err(refused(status, &answer));
    }
    let id = text(&answer, "id");
    let code = text(&answer, "code");
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(JoinRequestError::Http(format!("POST {target}: an answer with no usable request id")));
    }
    let ours = verification_code(identity.public_raw());
    if code != ours {
        return Err(JoinRequestError::Mismatch { theirs: code, ours });
    }
    Ok(Pending { id, code, group })
}

/// Asks once how the request `id` stands: `None` while it is pending.
pub async fn check(client: &reqwest::Client, url: &str, id: &str) -> Result<Option<Outcome>, JoinRequestError> {
    let origin = workspace_origin(url)?;
    let target = origin
        .join(&format!("{}/{id}", REQUESTS_PATH.trim_start_matches('/')))
        .map_err(|e| JoinRequestError::Url(e.to_string()))?;
    let response = client
        .get(target.clone())
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| JoinRequestError::Http(format!("GET {target}: {e}")))?;
    let (status, answer) = read(response).await?;
    if status != 200 {
        return Err(refused(status, &answer));
    }
    Ok(match text(&answer, "status").as_str() {
        "pending" => None,
        "approved" => {
            let credential = text(&answer, "credential");
            if credential.is_empty() || credential.chars().any(char::is_whitespace) {
                return Err(JoinRequestError::Http(format!("GET {target}: approved with no usable credential")));
            }
            Some(Outcome::Approved(credential))
        }
        "denied" => Some(Outcome::Denied(Some(text(&answer, "reason")).filter(|r| !r.is_empty()))),
        other => Some(Outcome::Ended(if other.is_empty() { "ended".into() } else { other.to_owned() })),
    })
}

/// Polls the request `id` every `every` until it ends or `timeout` passes.
pub async fn wait(
    client: &reqwest::Client,
    url: &str,
    id: &str,
    timeout: Duration,
    every: Duration,
) -> Result<Outcome, JoinRequestError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(outcome) = check(client, url, id).await? {
            return Ok(outcome);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(JoinRequestError::TimedOut(timeout));
        }
        tokio::time::sleep(every.min(deadline - now)).await;
    }
}

async fn read(mut response: reqwest::Response) -> Result<(u16, Value), JoinRequestError> {
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| JoinRequestError::Http(e.to_string()))? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_ANSWER {
            return Err(JoinRequestError::Http(format!("an answer over {MAX_ANSWER} bytes")));
        }
    }
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, value))
}

fn text(answer: &Value, field: &str) -> String {
    answer.get(field).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn refused(status: u16, answer: &Value) -> JoinRequestError {
    let message = text(answer, "error");
    // The workspace's text is shown to the user: keep it one printable line.
    let message: String = message.chars().filter(|c| !c.is_control()).take(300).collect();
    JoinRequestError::Refused { status, message: if message.is_empty() { "no reason given".into() } else { message } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_drops_the_path_and_refuses_other_schemes() {
        assert_eq!(workspace_origin("http://127.0.0.1:7671/#/groups").unwrap().as_str(), "http://127.0.0.1:7671/");
        assert!(workspace_origin("ftp://example.com").is_err());
        assert!(workspace_origin("http://user:pw@example.com").is_err());
    }

    #[test]
    fn the_code_is_six_base32_characters() {
        // The personal workspace's own code for this key (its InviteKeys.verificationCode).
        assert_eq!(verification_code(&[7u8; 32]), "9ER-6Z3");
    }
}
