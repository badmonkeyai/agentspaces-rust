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

//! A crate whose manifest sets `autotests = false` runs its integration tests as one binary,
//! `tests/integration.rs`. Cargo no longer finds the files under `tests/` by itself, so every
//! one of them must be a `mod` of that root, or it would never run.
//!
//! The test walks the workspace from this crate's manifest directory. Run from a packaged crate
//! (no workspace above it), it has nothing to check and passes.

use std::fs;
use std::path::{Path, PathBuf};

/// The integration-test root of a crate that sets `autotests = false`.
const ROOT: &str = "integration";

/// The workspace root: two directories above this crate, when a workspace manifest is there.
fn workspace_root() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).ok()?;
    manifest.contains("[workspace]").then_some(root)
}

/// The member directories: every directory under `crates/` and `examples/` with a manifest.
fn members(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for group in ["crates", "examples"] {
        let Ok(entries) = fs::read_dir(root.join(group)) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.path().join("Cargo.toml").is_file() {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// The names `root` declares with `mod <name>;`.
fn declared(root: &str) -> Vec<&str> {
    root.lines()
        .filter_map(|line| line.trim().strip_prefix("mod ")?.strip_suffix(';'))
        .collect()
}

#[test]
fn every_test_file_is_a_module_of_its_crates_integration_binary() {
    let Some(root) = workspace_root() else {
        return;
    };
    let mut missing = Vec::new();
    let mut checked = 0;
    for member in members(&root) {
        let manifest = fs::read_to_string(member.join("Cargo.toml")).expect("read the manifest");
        if !manifest.contains("autotests = false") {
            continue;
        }
        let tests = member.join("tests");
        let integration = fs::read_to_string(tests.join(format!("{ROOT}.rs")))
            .unwrap_or_else(|error| panic!("{}: {ROOT}.rs: {error}", tests.display()));
        let modules = declared(&integration);
        for entry in fs::read_dir(&tests).expect("read tests/").flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if stem == ROOT {
                continue;
            }
            checked += 1;
            if !modules.contains(&stem) {
                missing.push(
                    path.strip_prefix(&root)
                        .unwrap_or(&path)
                        .display()
                        .to_string(),
                );
            }
        }
    }
    assert!(checked > 0, "no crate sets autotests = false");
    assert!(
        missing.is_empty(),
        "test files that are not a `mod` of their crate's tests/{ROOT}.rs, so never run:\n  {}",
        missing.join("\n  ")
    );
}
