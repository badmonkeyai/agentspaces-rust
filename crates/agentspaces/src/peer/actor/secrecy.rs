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

//! Read secrecy for `closed` spaces on the actor (SPEC §7.5a *Read secrecy*, §5.3 *Gated
//! streams*; srad/authorization.md D29, AZ-E-04), the Rust counterpart of the D29 parts of
//! Java's `GossipBus` (`servingTo`, `streamGate`, `mayRelay`, `servesPayload`, the counted
//! kinds), `ReplicatedSpace` (`servingTo`, `dropBox`, `acknowledgementsFor`, `writerStates`) and
//! `PeerNode.sendViaRelay`.
//!
//! A holder serves a `closed` space's stream to a member only as the pair's [`Serving`] says:
//! both read, `FULL`; this replica reads and the member only writes, `COLLECT` (the member is a
//! drop box); this replica only writes and the member reads, `DELIVER`; else `NONE`, both ways.
//! Every path of this peer that serves a space asks it per member:
//!
//! - its rounds (the text digests or the audit's `hashes` it opens with, a drop box's
//!   collector carrying the acknowledgements or the SHA-256 of an empty digest), a dial-only
//!   peer's rounds and pulls toward its seed, and the targeted round with each member newly
//!   served when the warrants move;
//! - its answers: to an opening, a `want`, a text digest, a fetch by ids, a trie audit request
//!   and a relayed displaced-claim `DIGEST`, the stream named nowhere in the answer, and a fetch
//!   of nothing else drawing no `PULL_RESP`;
//! - the hashes of the `ACK` it answers a probe with (none at all when the `ACK` crosses a
//!   relay), and the comparison of a probe's hashes;
//! - the rumors it publishes, forwards and pushes to its seed: to members the stream is pushed
//!   to only; a stream it holds no replica of is relayed only to the space's readers (D29c);
//! - every frame it hands a relay (its seed for a dial-only peer, a member's declared relay for
//!   a listening one): one that names a gated stream crosses only a relay the stream is served
//!   to in full, else it is not sent and counted `unroutable`;
//! - payload blocks (and, through [`Peer::serves_payload`], the content swarm's pieces,
//!   manifests and tree roots) an entry of a gated space references, served only to a member
//!   the space answers (D29d).
//!
//! A request a member sent for a stream not served to it is withheld and counted by kind
//! ([`WITHHELD_KINDS`]). `HAVE`, `GRAFT`, `PRUNE` and probe piggyback items are never sent nor
//! answered by this peer (it runs no lazy push and sends no probes of its own), so those paths
//! do not exist here. A legacy group (no warrants) serves every stream to everyone, so nothing
//! here runs for it.
//!
//! [`Peer::serves_payload`]: crate::peer::Peer::serves_payload

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use agentspaces_wire::audit::DigestBody;
use agentspaces_wire::bodies::{
    self, KIND_ACK, KIND_DIGEST, KIND_PING, KIND_PULL_RESP, KIND_RUMOR, STREAM_SPACE_PREFIX,
};
use agentspaces_wire::cbor::Value;
use agentspaces_wire::serving as wire_serving;
use agentspaces_wire::warrants::{self, Serving, WITHHELD_KINDS};

use super::Actor;
use crate::peer::PeerError;
use crate::peer::SecrecyCounters;

/// The withheld requests logged at most once per member, kind and stream; past this many keys
/// the memory starts again.
const WITHHELD_LOGGED_MAX: usize = 1024;

/// What read secrecy counted and keeps on this peer ([module docs](self)).
#[derive(Debug, Default)]
pub(in crate::peer) struct Secrecy {
    /// Requests withheld, by kind.
    withheld: BTreeMap<&'static str, u64>,
    /// Requests withheld, by stream.
    withheld_by_stream: BTreeMap<String, u64>,
    /// The (member, kind, stream) keys already logged.
    withheld_logged: HashSet<String>,
    /// Pushes left out because the stream is not pushed to the member.
    pushes_skipped: u64,
    /// Frames of a gated stream no relay with read could carry, by stream.
    unroutable: BTreeMap<String, u64>,
    /// Answers this peer gave a reader as a drop box, each carrying only its own entries.
    drop_box_answers: u64,
    /// The streams whose entries reference each payload (a block CID or a content root).
    payload_streams: HashMap<String, BTreeSet<String>>,
    /// The members each held space was served to (`FULL` or `COLLECT`) at the last evidence
    /// change, so a member newly served gets a targeted round.
    served_at_evidence: HashMap<String, BTreeSet<String>>,
    /// Whether the warrants moved since the turn's end last looked.
    moved: bool,
}

/// The `e:` lines of a text digest, by entry id: the state hash each names.
fn named_states(digest: &[u8]) -> HashMap<String, String> {
    let mut named = HashMap::new();
    for line in digest.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let Some(rest) = line.strip_prefix("e:") else {
            continue;
        };
        if let Some((entry, hash)) = rest.split_once('=')
            && !entry.is_empty()
        {
            named.insert(entry.to_owned(), hash.to_owned());
        }
    }
    named
}

/// Lines joined as a text digest is: each followed by a line feed, in sorted order.
fn joined(lines: BTreeSet<String>) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}

/// The peer of a state's record issuer.
fn issuer_peer(state: &agentspaces_wire::cbor::Map) -> Option<&str> {
    state
        .get("record")
        .and_then(|record| record.get("issuer"))
        .and_then(Value::as_str)
        .map(warrants::peer_of)
}

impl Actor {
    /// Whether any stream may be gated here: the group is warranted (Java `GossipBus.gated`).
    pub(super) fn gated(&self) -> bool {
        self.warrants.is_some()
    }

    /// How a stream is served to `peer` now (Java `GossipBus.servingTo`): by the space's
    /// replica when this peer holds one, else by the gate (the space's readers alone, D29c);
    /// every stream of a legacy group, and every stream of no space, to everyone.
    pub(in crate::peer) fn serving_to(&mut self, stream: &str, peer: &str) -> Serving {
        if self.warrants.is_none() {
            return Serving::Full;
        }
        let Some(space) = warrants::space_of_stream(stream) else {
            return Serving::Full;
        };
        let held = stream.starts_with(STREAM_SPACE_PREFIX) && self.spaces.contains(space);
        let now = self.now();
        let me = self.peer_id.clone();
        let Some(index) = self.warrants.as_mut().and_then(|w| w.index_mut()) else {
            // A join by GroupID before its founding: nothing is known to judge by, so only the
            // `warrants` space (read by every member) is served.
            return if space == warrants::SPACE {
                Serving::Full
            } else {
                Serving::None
            };
        };
        if held {
            warrants::serving(index, &me, peer, space, now)
        } else {
            warrants::gate_serving(index, peer, space, now)
        }
    }

    /// Whether this peer holds a replica of a space's stream (Java: the bus holds a state for
    /// it), so a request for it that is not served is counted.
    pub(super) fn holds_stream(&self, stream: &str) -> bool {
        stream
            .strip_prefix(STREAM_SPACE_PREFIX)
            .is_some_and(|space| self.spaces.contains(space))
    }

    /// Whether a relayed displaced-claim `DIGEST` from `sender` is withheld for `stream` (SPEC
    /// §7.5a, D29: a displaced claim's stream is served as any): a held stream not served `FULL`
    /// to the sender is left out and counted as `displaced`.
    pub(super) fn displaced_withheld(&mut self, stream: &str, sender: &str) -> bool {
        if !self.gated()
            || !self.holds_stream(stream)
            || self.serving_to(stream, sender) == Serving::Full
        {
            return false;
        }
        self.withhold("displaced", sender, stream);
        true
    }

    /// Whether this peer's replica of `space` is a drop box now (D29b).
    pub(in crate::peer) fn is_drop_box(&mut self, space: &str) -> bool {
        if !self.spaces.contains(space) {
            return false;
        }
        let now = self.now();
        let me = self.peer_id.clone();
        self.warrants
            .as_mut()
            .and_then(|w| w.index_mut())
            .is_some_and(|index| warrants::drop_box(index, &me, space, now))
    }

    /// Counts what a member asked of a stream that was not served to it (Java
    /// `GossipBus.withhold`), logged once per member, kind and stream.
    pub(super) fn withhold(&mut self, kind: &'static str, from: &str, stream: &str) {
        let secrecy = &mut self.secrecy;
        *secrecy.withheld.entry(kind).or_default() += 1;
        *secrecy
            .withheld_by_stream
            .entry(stream.to_owned())
            .or_default() += 1;
        if secrecy.withheld_logged.len() >= WITHHELD_LOGGED_MAX {
            secrecy.withheld_logged.clear();
        }
        if secrecy
            .withheld_logged
            .insert(format!("{from}|{kind}|{stream}"))
        {
            tracing::info!(
                peer = %self.peer_id,
                from,
                kind,
                stream,
                "agentspaces: withheld {kind} of {stream}: the stream is not served to it (SPEC \
                 §7.5a, D29); counted, logged once per member"
            );
        }
    }

    /// Counts a push left out because the stream is not pushed to the member.
    pub(super) fn skip_push(&mut self) {
        self.secrecy.pushes_skipped = self.secrecy.pushes_skipped.saturating_add(1);
    }

    /// Whether this peer pushes a rumor of `stream` to `peer` (rumors are pushed only where the
    /// stream is served `FULL` or `DELIVER`); a push left out is counted.
    pub(super) fn pushes_to(&mut self, stream: &str, peer: &str) -> bool {
        if !self.gated() {
            return true;
        }
        let pushes = self.serving_to(stream, peer).pushes();
        if !pushes {
            self.skip_push();
        }
        pushes
    }

    /// Whether one of this peer's rumors (`body`, a RUMOR body) may go to its seed on the dialed
    /// link: the seed both receives and relays it, so the stream must be pushed to it (SPEC
    /// §7.5a, D29); while the seed is unknown only an ungated stream goes. A rumor held back is
    /// counted as a push left out.
    pub(super) fn pushes_to_seed(&mut self, body: &[u8]) -> bool {
        match bodies::parse_rumor(body) {
            Some(rumor) => self.pushes_stream_to_seed(&rumor.stream_id),
            None => true,
        }
    }

    /// Whether a rumor of `stream` may go to the seed ([`Actor::pushes_to_seed`]).
    pub(super) fn pushes_stream_to_seed(&mut self, stream: &str) -> bool {
        match self.seed_peer.clone() {
            Some(seed) => self.pushes_to(stream, &seed),
            None => {
                let pushes = self.serving_unknown(stream).pushes();
                if !pushes {
                    self.skip_push();
                }
                pushes
            }
        }
    }

    /// Whether a relay may carry a frame naming `streams` (Java `GossipBus.mayRelay`, D29c):
    /// every stream is served `FULL` to the relay.
    pub(super) fn may_relay(&mut self, relay: &str, streams: &BTreeSet<String>) -> bool {
        streams
            .iter()
            .all(|stream| self.serving_to(stream, relay) == Serving::Full)
    }

    /// Notes a frame of the gated `streams` that could not reach `target` because every relay to
    /// it lacks read (Java `GossipBus.unroutable`, D29c): counted per stream that `target` is
    /// served, and withheld as `relay`.
    pub(super) fn unroutable(&mut self, streams: &BTreeSet<String>, target: &str) {
        for stream in streams {
            if self.serving_to(stream, target) == Serving::None {
                continue;
            }
            *self.secrecy.unroutable.entry(stream.clone()).or_default() += 1;
            self.withhold("relay", target, stream);
            tracing::warn!(
                peer = %self.peer_id,
                target,
                stream = %stream,
                "agentspaces: a frame of a closed space found no relay that reads it (SPEC \
                 §7.5a, D29c): a reader with no reader link"
            );
        }
    }

    /// Whether a frame of `kind` carrying `body` may go to `to` through `relay` (D29c): a frame
    /// naming no gated stream always may; one that names one crosses only a relay that reads every
    /// stream it names, else it is counted unroutable and not sent.
    pub(super) fn relay_permits(&mut self, kind: &str, body: &[u8], relay: &str, to: &str) -> bool {
        if !self.gated() {
            return true;
        }
        let streams = streams_of(kind, body);
        if streams.is_empty() || self.may_relay(relay, &streams) {
            return true;
        }
        self.unroutable(&streams, to);
        false
    }

    /// The text digest this peer offers `partner` for `stream` (Java `GossipBus.fullDigests`):
    /// its own when the stream is served `FULL`, the acknowledgements of the partner's own
    /// entries when this peer collects from it (a drop box), and nothing otherwise.
    pub(super) fn digest_for(&mut self, partner: &str, stream: &str) -> Option<Vec<u8>> {
        if !self.gated() {
            return self.stream_digest(stream);
        }
        match self.serving_to(stream, partner) {
            Serving::Full => self.stream_digest(stream),
            Serving::Collect => {
                let space = stream.strip_prefix(STREAM_SPACE_PREFIX)?;
                Some(self.acknowledgements_for(space, partner))
            }
            Serving::Deliver | Serving::None => None,
        }
    }

    /// The acknowledgements a reader offers a drop box's writer in place of its digest (D29b,
    /// Java `ReplicatedSpace.acknowledgementsFor`): an `e:` line for each entry the writer's peer
    /// wrote that this replica holds, naming the hash of the state the writer itself wrote
    /// (D29i), never this replica's current hash, so a later take or completion here changes
    /// nothing the writer sees.
    pub(in crate::peer) fn acknowledgements_for(&self, space: &str, peer: &str) -> Vec<u8> {
        let Some(slot) = self.spaces.get(space) else {
            return Vec::new();
        };
        let lines: BTreeSet<String> = slot
            .store
            .states()
            .filter(|(_, joined)| issuer_peer(joined) == Some(peer))
            .filter_map(|(entry_id, _)| {
                slot.store
                    .writer_state(entry_id)
                    .map(|written| wire_serving::state_line(entry_id, written))
            })
            .collect();
        joined(lines)
    }

    /// A drop box's digest (D29b, Java `ReplicatedSpace.dropBoxDigest`): an `e:` line for each
    /// entry this peer wrote that no reader has acknowledged at its current state, and nothing
    /// else: empty, hence equal to the empty digest a reader opens with, once every own entry
    /// has arrived.
    pub(super) fn drop_box_digest(&self, space: &str) -> Vec<u8> {
        let Some(slot) = self.spaces.get(space) else {
            return Vec::new();
        };
        let lines: BTreeSet<String> = slot
            .store
            .states()
            .filter(|(_, joined)| issuer_peer(joined) == Some(self.peer_id.as_str()))
            .filter_map(|(entry_id, joined)| {
                let hash = wire_serving::state_hash(joined);
                (slot.store.drop_acked(entry_id) != Some(hash.as_str()))
                    .then(|| format!("e:{entry_id}={hash}"))
            })
            .collect();
        joined(lines)
    }

    /// A drop box's answer to a reader's acknowledgements (D29b, Java
    /// `ReplicatedSpace.dropBoxDelta`): the ids of every own entry the reader did not name and no
    /// reader acknowledged at its current state, and of every own entry the reader named at
    /// another state; every own entry the reader named counts as acknowledged at its current
    /// state from then on. Nothing but this peer's own entries is ever named.
    pub(super) fn drop_box_offers(&mut self, space: &str, remote: &[u8]) -> Vec<String> {
        let named = named_states(remote);
        let me = self.peer_id.clone();
        let Some(slot) = self.spaces.get_mut(space) else {
            return Vec::new();
        };
        let mut offers = Vec::new();
        let mut acked = Vec::new();
        for (entry_id, joined) in slot.store.states() {
            if issuer_peer(joined) != Some(me.as_str()) {
                continue;
            }
            let hash = wire_serving::state_hash(joined);
            let signed = slot.store.signed_state(entry_id).is_some();
            match named.get(entry_id) {
                None => {
                    if slot.store.drop_acked(entry_id) != Some(hash.as_str()) && signed {
                        offers.push(entry_id.to_owned());
                    }
                }
                Some(theirs) => {
                    if *theirs != hash && signed {
                        offers.push(entry_id.to_owned());
                    }
                    acked.push((entry_id.to_owned(), hash));
                }
            }
        }
        for (entry_id, hash) in acked {
            slot.store.note_drop_acked(&entry_id, &hash);
        }
        if !offers.is_empty() {
            self.secrecy.drop_box_answers = self.secrecy.drop_box_answers.saturating_add(1);
        }
        offers
    }

    /// The SHA-256 of this peer's drop box digest of a space's stream.
    pub(super) fn drop_box_hash(&self, space: &str) -> [u8; 32] {
        agentspaces_wire::crypto::port().sha256(&self.drop_box_digest(space))
    }

    // ------------------------------------------------------------------------- attach

    /// AZ-E-04: whether this peer may open a replica of `space` (Java
    /// `ReplicatedSpace.Builder.build` asking `refusesAttach`): with a counted book, a peer that
    /// neither reads nor writes a `closed` space attaches none, counted `no-read`; before the
    /// book the space opens and is served nothing until the holders' books say this peer reads
    /// it. A space already open, and every space of a legacy group, opens as before.
    pub(super) fn check_attach(&mut self, space: &str) -> Result<(), PeerError> {
        if !self.gated() || self.spaces.contains(space) {
            return Ok(());
        }
        let now = self.now();
        let me = self.peer_id.clone();
        let Some(index) = self.warrants.as_mut().and_then(|w| w.index_mut()) else {
            return Ok(());
        };
        let Some(explain) = warrants::refuses_attach(index, &me, space, now) else {
            return Ok(());
        };
        tracing::info!(peer = %me, space, "agentspaces: {explain}");
        Err(PeerError::NotAdmitted {
            agent: format!("{me}/{}", warrants::PEER_ASKS),
            operation: "attach".to_owned(),
            space: space.to_owned(),
            explain,
        })
    }

    // ------------------------------------------------------------------------- payloads (D29d)

    /// Notes that an entry of `space` references a payload held outside the space (a block CID
    /// or a content root), so the payload is served as the space is (Java
    /// `GossipBus.bindPayload`); only in a warranted group.
    pub(super) fn bind_payload(&mut self, space: &str, reference: &str) {
        if !self.gated() || reference.is_empty() {
            return;
        }
        self.secrecy
            .payload_streams
            .entry(reference.to_owned())
            .or_default()
            .insert(format!("{STREAM_SPACE_PREFIX}{space}"));
    }

    /// Forgets that `space` references a payload, once its entry is collected.
    pub(super) fn unbind_payload(&mut self, space: &str, reference: &str) {
        let stream = format!("{STREAM_SPACE_PREFIX}{space}");
        if let Some(streams) = self.secrecy.payload_streams.get_mut(reference) {
            streams.remove(&stream);
            if streams.is_empty() {
                self.secrecy.payload_streams.remove(reference);
            }
        }
    }

    /// Whether this peer serves a payload's bytes to `requester` (Java
    /// `GossipBus.servesPayload`, D29d): a payload no stream references is served as before; one
    /// that streams reference is served when one of them answers the requester. A refusal is
    /// counted as `payload`.
    pub(in crate::peer) fn serves_payload(&mut self, requester: &str, reference: &str) -> bool {
        let Some(streams) = self.secrecy.payload_streams.get(reference).cloned() else {
            return true;
        };
        if streams.is_empty() {
            return true;
        }
        for stream in &streams {
            if self.serving_to(stream, requester).answers() {
                return true;
            }
        }
        if let Some(first) = streams.iter().next() {
            self.withhold("payload", requester, first);
        }
        false
    }

    // ------------------------------------------------------------------------- the warrants move

    /// Notes that the warrants moved: the turn's end runs [`Actor::serving_moved`].
    pub(super) fn note_serving_moved(&mut self) {
        self.secrecy.moved = true;
    }

    /// At a turn's end: when the warrants moved during it, [`Actor::serving_moved`].
    pub(super) fn after_serving_moved(&mut self) {
        if std::mem::take(&mut self.secrecy.moved) {
            self.serving_moved();
        }
    }

    /// The warrants moved (Java `ReplicatedSpace.servingMoved`): each member newly served a held
    /// gated space (as a reader, or as a drop box this peer collects from) gets a targeted round
    /// at once, so a grant that arrives starts the flow within one round.
    pub(super) fn serving_moved(&mut self) {
        if !self.gated() || self.closed {
            return;
        }
        let mut partners: Vec<String> = self.hub.routes.keys().cloned().collect();
        if let Some(seed) = &self.seed_peer
            && self.link.is_some()
            && !self.joining
            && !partners.contains(seed)
        {
            partners.push(seed.clone());
        }
        let mut owed: BTreeSet<String> = BTreeSet::new();
        for space in self.spaces.names() {
            let stream = format!("{STREAM_SPACE_PREFIX}{space}");
            let mut now_served = BTreeSet::new();
            for member in &partners {
                if matches!(
                    self.serving_to(&stream, member),
                    Serving::Full | Serving::Collect
                ) {
                    now_served.insert(member.clone());
                }
            }
            let before = self
                .secrecy
                .served_at_evidence
                .insert(space.clone(), now_served.clone())
                .unwrap_or_default();
            owed.extend(now_served.difference(&before).cloned());
        }
        self.secrecy
            .served_at_evidence
            .retain(|space, _| self.spaces.contains(space));
        for member in owed {
            if self.hub.listening {
                self.round_with(&member);
            } else if self.seed_peer.as_deref() == Some(member.as_str()) {
                self.dial_round_now();
            }
        }
    }

    /// What read secrecy counted.
    pub(super) fn secrecy_counters(&self) -> SecrecyCounters {
        let mut withheld: BTreeMap<String, u64> = WITHHELD_KINDS
            .iter()
            .map(|kind| ((*kind).to_owned(), 0))
            .collect();
        for (kind, count) in &self.secrecy.withheld {
            withheld.insert((*kind).to_owned(), *count);
        }
        SecrecyCounters {
            withheld,
            withheld_by_stream: self.secrecy.withheld_by_stream.clone(),
            pushes_skipped: self.secrecy.pushes_skipped,
            unroutable_by_stream: self.secrecy.unroutable.clone(),
            drop_box_answers: self.secrecy.drop_box_answers,
        }
    }

    /// The text digest a dial-only peer opens a round or a pull with toward its seed for
    /// `stream` (`text` its own digest, empty for a pull of everything): the seed's serving
    /// decides, as [`Actor::digest_for`] does; `None` leaves the stream out. Before the seed has
    /// named itself (its first frame addressed to this peer), a `closed` space is pulled only
    /// when this peer reads it: a pull carries nothing of the space, and a seed that does not
    /// read it withholds the answer.
    pub(super) fn seed_digest(&mut self, stream: &str, text: Vec<u8>) -> Option<Vec<u8>> {
        if !self.gated() || warrants::space_of_stream(stream).is_none() {
            return Some(text);
        }
        let serving = match self.seed_peer.clone() {
            Some(seed) => self.serving_to(stream, &seed),
            None => {
                let me = self.peer_id.clone();
                match self.serving_unknown(stream) {
                    Serving::Full => Serving::Full,
                    _ if self.serving_to(stream, &me) == Serving::Full => Serving::Full,
                    other => other,
                }
            }
        };
        match serving {
            Serving::Full => Some(text),
            Serving::Collect => {
                let space = stream.strip_prefix(STREAM_SPACE_PREFIX)?;
                let seed = self.seed_peer.clone()?;
                Some(self.acknowledgements_for(space, &seed))
            }
            Serving::Deliver | Serving::None => None,
        }
    }

    /// How a stream is served to a member nobody knows yet: `warrants` and every space that is
    /// not `closed` to everyone, every `closed` space to nobody.
    fn serving_unknown(&mut self, stream: &str) -> Serving {
        let Some(space) = warrants::space_of_stream(stream) else {
            return Serving::Full;
        };
        if space == warrants::SPACE {
            return Serving::Full;
        }
        let now = self.now();
        let open = self
            .warrants
            .as_mut()
            .and_then(|w| w.index_mut())
            .is_some_and(|index| {
                warrants::space_posture(index, space, now) != warrants::Posture::Closed
            });
        if open { Serving::Full } else { Serving::None }
    }
}

/// The streams a frame names (Java `PeerNode.streamsOf`): a rumor's stream, the streams a
/// digest or a pull answer names, and the streams a probe's or an acknowledgement's hashes name.
/// Read without verifying; this peer made the body itself.
pub(super) fn streams_of(kind: &str, body: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    match kind {
        KIND_RUMOR => {
            if let Some(rumor) = bodies::parse_rumor(body) {
                out.insert(rumor.stream_id);
            }
        }
        KIND_DIGEST => {
            if let Ok(digest) = agentspaces_wire::audit::parse_digest(body) {
                collect_digest(&digest, &mut out);
            }
        }
        KIND_PULL_RESP => {
            if let Ok(resp) = agentspaces_wire::audit::parse_pull_resp(body) {
                out.extend(resp.deltas.into_iter().map(|(stream, _)| stream));
                out.extend(
                    resp.remainder
                        .into_iter()
                        .flatten()
                        .map(|(stream, _)| stream),
                );
            }
        }
        KIND_PING | KIND_ACK => {
            if let Some(Ok(probe)) =
                bodies::decode_body(kind, body).map(|map| bodies::probe_hashes(&map))
            {
                out.extend(probe.hashes.into_iter().flatten().map(|(stream, _)| stream));
            }
        }
        _ => {}
    }
    out
}

fn collect_digest(digest: &DigestBody, out: &mut BTreeSet<String>) {
    for pairs in [&digest.digests, &digest.hashes] {
        out.extend(pairs.iter().flatten().map(|(stream, _)| stream.clone()));
    }
    out.extend(digest.want.iter().flatten().cloned());
    out.extend(
        digest
            .tree
            .iter()
            .flatten()
            .map(|(stream, _)| stream.clone()),
    );
    out.extend(
        digest
            .ids
            .iter()
            .flatten()
            .map(|(stream, _)| stream.clone()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::WarrantsConfig;
    use crate::peer::actor::tests::test_actor;
    use crate::peer::actor::warrants::WarrantsState;
    use agentspaces_wire::identity::Identity;
    use agentspaces_wire::warrants::{
        CustomRole, Instant as GrantInstant, Permission, Posture, RoleBook, RoleGrant, SpaceRule,
        WarrantsIndex,
    };

    /// An index whose book closes `ledger` and grants `reporter` (read ledger) to `reader`, from
    /// now on the actor's clock.
    fn index(founder: &Identity, reader: &str) -> WarrantsIndex {
        use crate::clock::Clock;
        let now = crate::clock::SystemClock.now_ms();
        let group = "zGroup";
        let mut index = WarrantsIndex::new(group, founder.peer_id());
        let book = RoleBook::new(
            group,
            1,
            &format!("{now}:0:{}", founder.peer_id()),
            Posture::Guarded,
            Vec::new(),
            vec![(
                "reporter".to_owned(),
                CustomRole::new("Reads", vec![Permission::parse("read ledger").unwrap()]).unwrap(),
            )],
            vec![(
                "ledger".to_owned(),
                SpaceRule::new(Posture::Closed, None).unwrap(),
            )],
            None,
            founder.peer_id(),
            founder.public_raw(),
            None,
        )
        .unwrap()
        .signed(founder);
        index.offer_book(&book, now);
        let grant = RoleGrant::new(
            group,
            &warrants::peer_subject(reader),
            vec!["reporter".to_owned()],
            1,
            1,
            &format!("{now}:1:{}", founder.peer_id()),
            GrantInstant::from_millis(now - 1000),
            GrantInstant::from_millis(now + warrants::DEFAULT_GRANT_LIFETIME_MILLIS),
            founder.peer_id(),
            founder.public_raw(),
            None,
        )
        .unwrap()
        .signed(founder);
        index.offer_grant(&grant, now, true);
        index
    }

    #[test]
    fn a_frame_names_the_streams_of_its_body() {
        let rumor = bodies::rumor_body("space:ledger", "w:1", 3, b"x");
        assert_eq!(
            streams_of(KIND_RUMOR, &rumor)
                .into_iter()
                .collect::<Vec<_>>(),
            ["space:ledger"]
        );
        let digest = DigestBody {
            digests: Some(vec![("space:a".to_owned(), Vec::new())]),
            hashes: Some(vec![("space:b".to_owned(), vec![0; 32])]),
            want: Some(vec!["space:c".to_owned()]),
            ids: Some(vec![("space:d".to_owned(), vec!["e".to_owned()])]),
            ..DigestBody::default()
        };
        assert_eq!(
            streams_of(KIND_DIGEST, &digest.encode())
                .into_iter()
                .collect::<Vec<_>>(),
            ["space:a", "space:b", "space:c", "space:d"]
        );
        assert!(streams_of("PIPE_DATA", b"anything").is_empty());
        let named = named_states(b"e:one=h1\nc:one=x\ne:two=h2\n");
        assert_eq!(named.len(), 2);
        assert_eq!(named.get("two").map(String::as_str), Some("h2"));
        let lines: BTreeSet<String> = ["e:b=2", "e:a=1"].iter().map(|l| (*l).to_owned()).collect();
        assert_eq!(joined(lines), b"e:a=1\ne:b=2\n");
    }

    #[tokio::test]
    async fn a_gated_frame_crosses_only_a_relay_that_reads_it_and_is_counted_when_none_does() {
        let (mut actor, ..) = test_actor();
        // A legacy group gates nothing.
        let rumor = bodies::rumor_body("space:ledger", "w:1", 3, b"x");
        assert!(actor.relay_permits(KIND_RUMOR, &rumor, "relay", "target"));
        let founder = Identity::generate().unwrap();
        let reader = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let mut state = WarrantsState::new(WarrantsConfig::new());
        state.bind_for_test(index(&founder, reader.peer_id()));
        actor.warrants = Some(state);
        // The stream is relayed (D29c) only to and through the space's readers.
        assert_eq!(
            actor.serving_to("space:ledger", reader.peer_id()),
            Serving::Full
        );
        assert_eq!(
            actor.serving_to("space:ledger", other.peer_id()),
            Serving::None
        );
        assert_eq!(
            actor.serving_to("space:jobs", other.peer_id()),
            Serving::Full
        );
        assert_eq!(
            actor.serving_to("pdt:ledger:main", other.peer_id()),
            Serving::None
        );
        assert!(actor.relay_permits(KIND_RUMOR, &rumor, founder.peer_id(), reader.peer_id()));
        assert!(!actor.relay_permits(KIND_RUMOR, &rumor, other.peer_id(), reader.peer_id()));
        let jobs = bodies::rumor_body("space:jobs", "w:2", 3, b"x");
        assert!(actor.relay_permits(KIND_RUMOR, &jobs, other.peer_id(), reader.peer_id()));
        let counters = actor.secrecy_counters();
        assert_eq!(counters.unroutable_by_stream.get("space:ledger"), Some(&1));
        assert_eq!(counters.withheld.get("relay"), Some(&1));
        // A frame for a member the stream is not served to is not counted unroutable.
        assert!(!actor.relay_permits(KIND_RUMOR, &rumor, other.peer_id(), other.peer_id()));
        assert_eq!(
            actor
                .secrecy_counters()
                .unroutable_by_stream
                .get("space:ledger"),
            Some(&1)
        );
        // Payloads: one bound to the closed space goes only to its readers.
        actor.bind_payload("ledger", "zBlock");
        assert!(actor.serves_payload(reader.peer_id(), "zBlock"));
        assert!(!actor.serves_payload(other.peer_id(), "zBlock"));
        assert!(actor.serves_payload(other.peer_id(), "zUnbound"));
        assert_eq!(actor.secrecy_counters().withheld.get("payload"), Some(&1));
        actor.unbind_payload("ledger", "zBlock");
        assert!(actor.serves_payload(other.peer_id(), "zBlock"));
    }
}
