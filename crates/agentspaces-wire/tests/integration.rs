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
//! them once per file. Run one file with `cargo test -p agentspaces-wire --test integration <file>::`.

mod audit_fold;
mod common;

mod acks_and_probes;
mod ads_golden;
mod adversarial;
mod audit_fetch_order;
mod audit_golden;
mod audit_vectors;
mod beacon_golden;
mod canonical_forms;
mod content_golden;
mod filters_golden;
mod fold_golden;
mod founding_golden;
mod frames_golden;
mod golden_coverage;
mod hlc_seed;
mod horizon_golden;
mod horizon_properties;
mod identity_golden;
mod jackson_text;
mod jackson_wire;
mod layer_a_golden;
mod layer_c_seams;
mod pdt_golden;
mod rbe_attacks;
mod records_golden;
mod revocation_golden;
mod serving_golden;
mod session_golden;
mod social_golden;
mod trie_properties;
mod vote_golden;
mod warrants_golden;
mod warrants_index;
mod wire_encoding;
