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

//! Every integration test of this crate, in one test binary. Each file under tests/ is a
//! module here: one binary links the dependencies once, where one binary per file linked
//! them once per file. Run one file with `cargo test -p agentspaces --test integration <file>::`.

mod support;

mod agents;
mod audit_peers;
mod catalog;
mod compile_errors;
mod content_artifacts;
mod content_due;
mod content_trees;
mod derive;
mod dial_rounds;
mod durable_spaces;
mod entries;
mod fleet_yaml;
mod interop_agents;
mod interop_audit;
mod interop_content;
mod interop_java;
mod interop_rounds;
mod interop_rules;
mod interop_settle;
mod interop_spaces;
mod join;
mod keystore_config;
mod listen;
mod listen_admission;
mod listen_attacks;
mod listen_cluster;
mod listen_config;
mod listen_java;
mod model_wire;
mod model_wire_golden;
mod peer_hardening;
mod peer_robustness;
mod rbe_attacks;
mod read_secrecy;
mod replication_rules;
mod settle_guarantee;
mod space_hardening;
mod space_verbs;
mod suspend_subscription;
mod targeted_relay;
mod transport_tls;
mod typed_space;
mod warrants;
