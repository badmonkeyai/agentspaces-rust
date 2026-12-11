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

//! Read secrecy for `closed` spaces (SPEC §7.5a *Read secrecy*, §5.3 *Gated streams*;
//! srad/authorization.md D29, AZ-E-04), the judgements of Java's `WarrantsAdmission` (`serving`,
//! `readsAll`, `readsAny`, `admitsRead`, `explainRead`, `dropBox`, `refusesAttach`) and
//! `GroupWarrants.servingTo` over one replica's [`WarrantsIndex`]. The peer asks them on every path
//! that serves a space's state, and for every local read; nothing here adds a frame, a field, a
//! hint or a vector, and a space that is not `closed` (and `warrants`) is served to everyone.

use crate::cbor::Map;

use super::index::{WarrantsIndex, covers_space, posture_of};
use super::permission::{READ, TAKE};
use super::{Posture, SPACE};

/// How a replica serves a space's stream to one member (Java `ReconcilableState.Serving`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Serving {
    /// Both replicas read the stream: every path serves it, as before D29.
    Full,
    /// This replica reads the stream and the member may only write its own entries into it (a
    /// drop box, D29b): this replica pulls the member's own entries in the rounds it opens,
    /// offering only the acknowledgements of the member's own entries, and serves the member
    /// nothing else on any path.
    Collect,
    /// This replica may only write its own entries into the stream and the member reads it (the
    /// drop box's writer side, D29b): it pushes its own new entries to the member and answers
    /// the member's pulls with them, and offers the stream in nothing it opens itself.
    Deliver,
    /// Left out both ways: no rumor, probe hash, digest, delta, fetch or audit.
    None,
}

impl Serving {
    /// Whether this replica pushes the stream's items to the member (rumors).
    pub fn pushes(self) -> bool {
        matches!(self, Serving::Full | Serving::Deliver)
    }

    /// Whether this replica answers the member's pulls of the stream (deltas for a digest,
    /// fetches by id).
    pub fn answers(self) -> bool {
        matches!(self, Serving::Full | Serving::Deliver)
    }

    /// Java's name of the serving.
    pub fn as_str(self) -> &'static str {
        match self {
            Serving::Full => "FULL",
            Serving::Collect => "COLLECT",
            Serving::Deliver => "DELIVER",
            Serving::None => "NONE",
        }
    }
}

/// The kinds of request a holder withholds and counts (Java `GossipBus.WITHHELD_KINDS`): what a
/// member asked of a stream that was not served to it.
pub const WITHHELD_KINDS: [&str; 10] = [
    "digest",
    "want",
    "pull",
    "fetch",
    "audit",
    "displaced",
    "graft",
    "probe",
    "relay",
    "payload",
];

/// The space a gossip stream belongs to (Java `GroupWarrants.spaceOf`): a space's stream
/// (`space:<name>`) and a ref's push stream (`pdt:<space>:<ref>`); `None` for a stream of no
/// space.
pub fn space_of_stream(stream: &str) -> Option<&str> {
    if let Some(space) = stream.strip_prefix("space:") {
        return Some(space);
    }
    let rest = stream.strip_prefix("pdt:")?;
    rest.split_once(':').map(|(space, _)| space)
}

/// The space's posture under the counted book as the admission reads it: `warrants` keeps its own
/// rule (guarded), every other space is `closed` before any book counts (D27).
pub fn posture(index: &mut WarrantsIndex, space: &str, now_ms: i64) -> Posture {
    if space == SPACE {
        return Posture::Guarded;
    }
    posture_of(index.book(now_ms), space)
}

/// How this replica (`self_peer`) serves `space` to `peer` now (Java
/// `WarrantsAdmission.serving`), judged by this replica's own counted book for both peers: both
/// read, [`Serving::Full`]; this one reads and the member writes without reading,
/// [`Serving::Collect`]; this one writes without reading and the member reads,
/// [`Serving::Deliver`]; anything else [`Serving::None`], both ways. Only a `closed` space is
/// ever withheld.
pub fn serving(
    index: &mut WarrantsIndex,
    self_peer: &str,
    peer: &str,
    space: &str,
    now_ms: i64,
) -> Serving {
    if posture(index, space, now_ms) != Posture::Closed {
        return Serving::Full;
    }
    let self_reads = index.peer_reads(self_peer, space, now_ms);
    let peer_reads = index.peer_reads(peer, space, now_ms);
    if self_reads && peer_reads {
        return Serving::Full;
    }
    if self_reads && index.peer_writes(peer, space, now_ms) {
        return Serving::Collect;
    }
    if peer_reads && index.peer_writes(self_peer, space, now_ms) {
        return Serving::Deliver;
    }
    Serving::None
}

/// How a stream of `space` that this peer holds no replica of is served to `peer` (D29c; Java
/// `GroupWarrants.servingTo`): to the space's readers alone.
pub fn gate_serving(index: &mut WarrantsIndex, peer: &str, space: &str, now_ms: i64) -> Serving {
    if index.peer_reads(peer, space, now_ms) {
        Serving::Full
    } else {
        Serving::None
    }
}

/// D29b: whether this replica of `space` is a drop box now: its peer may write the closed space
/// and may not read it (Java `WarrantsAdmission.dropBox`).
pub fn drop_box(index: &mut WarrantsIndex, self_peer: &str, space: &str, now_ms: i64) -> bool {
    space != SPACE
        && posture(index, space, now_ms) == Posture::Closed
        && !index.peer_reads(self_peer, space, now_ms)
        && index.peer_writes(self_peer, space, now_ms)
}

/// AZ-E-04: the refusal to attach a replica of a `closed` space for a peer that may neither read
/// nor write it under a counted book (Java `WarrantsAdmission.refusesAttach`), counted `no-read`
/// with verb `read`. Before the book counts the answer waits (`None`): the space is built, and
/// holders serve it nothing until their books say this peer reads it.
pub fn refuses_attach(
    index: &mut WarrantsIndex,
    self_peer: &str,
    space: &str,
    now_ms: i64,
) -> Option<String> {
    if space == SPACE
        || index.book(now_ms).is_none()
        || posture(index, space, now_ms) != Posture::Closed
        || index.peer_reads(self_peer, space, now_ms)
        || index.peer_writes(self_peer, space, now_ms)
    {
        return None;
    }
    index.refusals_mut().refused(space, READ, "no-read");
    Some(format!(
        "cannot attach the closed space '{space}': peer {self_peer} holds no read on it (SPEC \
         §7.5a, AZ-E-04); a steward or an officer may grant read {space}, or write {space} to \
         use it as a drop box"
    ))
}

/// D29h: an agent reads every entry of the space when the space is not `closed`, when it is an
/// officer, or when a role of its subjects holds `read <space>` (or `read *`) without a kind
/// (Java `WarrantsAdmission.readsAll`). Before the book every space is `closed` (D27), so only
/// the founder's agents read.
pub fn reads_all(index: &mut WarrantsIndex, agent: &str, space: &str, now_ms: i64) -> bool {
    if posture(index, space, now_ms) != Posture::Closed {
        return true;
    }
    index
        .judge(agent, READ, space, None, false, &Map::new(), now_ms)
        .permitted
}

/// D29h: an agent may read some entry when it reads all of them, or when a role of its subjects
/// holds `read` or `take` on the space for some kind (Java `WarrantsAdmission.readsAny`; D29g per
/// agent: an agent that may take sees what it may take). A refusal is counted with verb `read`;
/// the caller logs it. The peer does not ask when the agent issued an entry it holds (D44: the
/// agent then reads its own entries).
pub fn reads_any(index: &mut WarrantsIndex, agent: &str, space: &str, now_ms: i64) -> bool {
    if reads_all(index, agent, space, now_ms)
        || any_kind(index, agent, READ, space, now_ms)
        || any_kind(index, agent, TAKE, space, now_ms)
    {
        return true;
    }
    let decision = index.judge(agent, READ, space, None, false, &Map::new(), now_ms);
    let reason = decision.reason.unwrap_or_default();
    index.refusals_mut().refused(space, READ, &reason);
    false
}

/// D29h, per entry (Java `WarrantsAdmission.admitsRead`): the agent may read the entry of `kind`
/// (`own` when the agent wrote it) when it reads every entry, or when a permission of its roles
/// covers reading its kind, or taking it. D44: an agent always reads the entries it issued
/// itself, whatever its read rights, as its replica holds them; it learns nothing more of what
/// became of them (D29i).
pub fn admits_read(
    index: &mut WarrantsIndex,
    agent: &str,
    space: &str,
    kind: Option<&str>,
    own: bool,
    now_ms: i64,
) -> bool {
    if own || reads_all(index, agent, space, now_ms) {
        return true;
    }
    let none = Map::new();
    index
        .judge(agent, READ, space, kind, false, &none, now_ms)
        .permitted
        || index
            .judge(agent, TAKE, space, kind, own, &none, now_ms)
            .permitted
}

/// What a refused read needs (Java `WarrantsAdmission.explainRead`).
pub fn explain_read(index: &mut WarrantsIndex, agent: &str, space: &str, now_ms: i64) -> String {
    index
        .judge(agent, READ, space, None, false, &Map::new(), now_ms)
        .explain
}

/// Whether a role of the agent holds `verb` on the space for some kind (Java `anyKind`).
fn any_kind(index: &mut WarrantsIndex, agent: &str, verb: &str, space: &str, now_ms: i64) -> bool {
    let Some(book) = index.book(now_ms).cloned() else {
        return false;
    };
    index.roles(agent, now_ms).iter().any(|role| {
        book.role(role).is_some_and(|custom| {
            custom
                .grants
                .iter()
                .any(|p| !p.is_operation() && p.verb() == verb && covers_space(p, space))
        })
    })
}
