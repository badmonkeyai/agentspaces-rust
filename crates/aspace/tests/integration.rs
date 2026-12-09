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
//! them once per file. Run one file with `cargo test -p aspace --test integration <file>::`.

#[macro_use]
mod support;

mod cli;
mod cli_java;
mod clients_seed;
mod daemon;
mod daemon_e2e;
mod license_headers;
mod mcp;
mod mcp_clients;
mod public_text;
mod seed;
mod seed_beacon;
mod test_layout;
mod two_peers;
