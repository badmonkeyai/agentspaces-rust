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
//! The bootstrap locators of AgentSpaces for Rust (the Java `agentspaces-bootstrap` project, with Java as the authority on behavior): how a peer finds a
//! group's first seeds beyond its configured list.
//!
//! | Locator | What it asks |
//! |---|---|
//! | [`UrlLocator`] (`url`) | a signed beacon document over HTTPS (HTTP and private addresses only when allowed) |
//! | [`DocumentLocator`] (`document`) | a beacon document in a file |
//! | [`TxtLocator`] (`dns-txt`) | the TXT record `agentspaces.<domain>`, whose `url=` it follows |
//! | [`SrvLocator`] (`dns-srv`) | SRV records at an owner name the configuration gives |
//! | [`DnsSdLocator`] (`dns-sd`) | DNS-SD under `_agentspaces._tcp.<domain>` |
//! | [`K8sLocator`] (`k8s`) | the SRV records Kubernetes publishes for a headless service's port |
//!
//! The chain, the seeds locator, and the re-ask live in the `agentspaces` crate
//! ([`agentspaces::bootstrap`]); [`assemble`] builds a chain from a fleet file's `bootstrap:`
//! settings, as Java's `LocatorAssembly` and `ChainComposer` do.

mod assemble;
mod dns;
mod dnssd;
mod document;
mod domain;
mod from_config;
pub mod join_request;
mod multicast;
mod srv;
mod txt;
mod url;

pub use assemble::{AssemblyError, assemble};
pub use dns::{DnsResolver, HickoryResolver, InMemoryResolver, Srv};
pub use dnssd::DnsSdLocator;
pub use document::{DocumentLocator, hint_from_document};
pub use domain::DomainFinder;
pub use from_config::bootstrap_for;
pub use multicast::{MulticastBeacon, MulticastLocator, DEFAULT_GROUP, DEFAULT_INTERVAL, MAX_DATAGRAM};
pub use srv::{K8sLocator, SrvLocator};
pub use txt::TxtLocator;
pub use url::{Discovered, UrlLocator, UrlOptions, is_private};
