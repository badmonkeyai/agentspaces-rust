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

//! Takes heard before their entry (srad/authorization.md D50): a claim on an entry a replica does
//! not hold is judged by the entry's real writer, which only the record names, so it waits here
//! until the record arrives (Java `ReplicatedSpace.pendingClaims`).

use std::collections::{HashMap, VecDeque};

use crate::fold::ACK_CAP;

/// The most entries of one space with claims waiting: the acknowledgement cap (8,192).
pub const MAX_PENDING_CLAIM_ENTRIES: usize = ACK_CAP;
/// The most claims waiting for one entry; the oldest goes first.
pub const MAX_PENDING_CLAIMS_PER_ENTRY: usize = 4;

/// The claims of one space waiting for their entry's record, by entry, eldest entry first; bounded
/// at [`MAX_PENDING_CLAIM_ENTRIES`] entries and [`MAX_PENDING_CLAIMS_PER_ENTRY`] claims each.
#[derive(Debug, Clone)]
pub struct PendingClaims<C> {
    order: VecDeque<String>,
    claims: HashMap<String, Vec<C>>,
}

impl<C> Default for PendingClaims<C> {
    fn default() -> Self {
        PendingClaims {
            order: VecDeque::new(),
            claims: HashMap::new(),
        }
    }
}

impl<C: PartialEq> PendingClaims<C> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps `claim` for `entry_id` until its record arrives; false when the same claim already
    /// waits. Past the bounds the eldest entry (or the entry's oldest claim) is let go.
    pub fn hold(&mut self, entry_id: &str, claim: C) -> bool {
        if let Some(waiting) = self.claims.get_mut(entry_id) {
            if waiting.contains(&claim) {
                return false;
            }
            if waiting.len() >= MAX_PENDING_CLAIMS_PER_ENTRY {
                waiting.remove(0);
            }
            waiting.push(claim);
            return true;
        }
        while self.claims.len() >= MAX_PENDING_CLAIM_ENTRIES {
            match self.order.pop_front() {
                Some(eldest) => {
                    self.claims.remove(&eldest);
                }
                None => break,
            }
        }
        self.order.push_back(entry_id.to_owned());
        self.claims.insert(entry_id.to_owned(), vec![claim]);
        true
    }

    /// The claims waiting for `entry_id`, removed: its record is here, so each is judged now.
    pub fn take(&mut self, entry_id: &str) -> Vec<C> {
        match self.claims.remove(entry_id) {
            Some(waiting) => {
                self.order.retain(|id| id != entry_id);
                waiting
            }
            None => Vec::new(),
        }
    }

    /// Whether claims wait for `entry_id`.
    pub fn waits(&self, entry_id: &str) -> bool {
        self.claims.contains_key(entry_id)
    }

    /// How many entries have claims waiting.
    pub fn len(&self) -> usize {
        self.claims.len()
    }

    /// Whether no claim waits.
    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_waits_for_its_entry_once_and_is_bounded() {
        let mut pending = PendingClaims::new();
        assert!(pending.hold("e", 1));
        assert!(!pending.hold("e", 1), "the same claim waits once");
        for c in 2..=6 {
            assert!(pending.hold("e", c));
        }
        assert_eq!(
            pending.take("e"),
            vec![3, 4, 5, 6],
            "the oldest claims go first"
        );
        assert!(pending.take("e").is_empty());
        for i in 0..=MAX_PENDING_CLAIM_ENTRIES {
            pending.hold(&format!("e{i}"), 0);
        }
        assert_eq!(pending.len(), MAX_PENDING_CLAIM_ENTRIES);
        assert!(
            !pending.waits("e0"),
            "the eldest entry is let go past the bound"
        );
        assert!(pending.waits(&format!("e{MAX_PENDING_CLAIM_ENTRIES}")));
    }
}
