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

//! Fail-back: a peer whose dialed link went to a seed other than its first moves back to the
//! first seed once that seed answers again (owner decision of 2026-12-28).
//!
//! A lost link fails over to another seed first ([`Actor::candidate_seeds`]), and nothing ever
//! moved the peer back. A beacon lists every listening member of a group as a seed, so after its
//! first seed restarts, a peer stays linked to whichever member answered: a dashboard, a console,
//! another tool. The spaces still flow through that member, but the first seed holds no link to
//! the peer, so the frames it addresses to the peer (a content swarm's `NODE_WANT`, say) reach no
//! one while the seed believes it sent them (harness-file-history, 2026-12-28).
//!
//! # The rule
//!
//! - **When.** While the dialed link goes to any seed but the first of the peer's seed list, the
//!   peer dials the first seed [`PeerConfig::failback_after`](crate::peer::PeerConfig::failback_after)
//!   ([`FAILBACK_FIRST`], 30 s, by default) after the link came up, and again on each miss after
//!   twice the last wait, up to [`FAILBACK_MOST`] (5 min). A peer whose list has
//!   one seed, or whose link already goes to the first, dials nothing.
//! - **Move.** When the dial opens a channel, the peer takes it as its link, closes the old one,
//!   and resumes on the new one as after a redial: it re-introduces itself, re-pulls, sends its
//!   stream hashes, and says [`PeerEvent::Reconnected`](crate::peer::PeerEvent::Reconnected). The
//!   change is no outage: no `Disconnected` is said, and the reconnect window and redial table
//!   are untouched.
//! - **Off the loop.** The dial runs in a task of its own, bounded by the dial timeout, and
//!   reports back on the loop's inbound queue; a dial whose answer comes after the link changed
//!   (lost, or replaced) is closed unused.

use std::time::Duration;

use tokio::time::Instant;

use super::{Actor, Inbound, bump, dial_one};
use crate::peer::Seed;
use crate::transport::Channel;

/// How long after a link to a later seed came up the peer first dials its first seed, by default.
pub(super) const FAILBACK_FIRST: Duration = Duration::from_secs(30);
/// The longest wait between two fail-back dials that missed.
pub(super) const FAILBACK_MOST: Duration = Duration::from_secs(300);

/// The fail-back state: when the next dial of the first seed is due, how long the wait after a
/// miss is, and which dial is in flight (answers of any other are stale).
#[derive(Debug, Default)]
pub(super) struct FailBack {
    due: Option<Instant>,
    wait: Duration,
    attempt: u64,
    dialing: bool,
}

impl Actor {
    /// The seed the peer prefers: the first of its seed list.
    fn preferred_seed(&self) -> Option<&Seed> {
        self.seeds.first()
    }

    /// Whether the dialed link goes to a seed other than the preferred one.
    fn off_preferred(&self) -> bool {
        self.link.is_some()
            && self
                .preferred_seed()
                .is_some_and(|first| self.current_seed.as_ref() != Some(first))
    }

    /// After a link came up: arm the first fail-back dial when it went to a later seed, else
    /// clear any.
    pub(super) fn arm_failback(&mut self) {
        let attempt = self.failback.attempt.wrapping_add(1);
        self.failback = FailBack {
            attempt,
            ..FailBack::default()
        };
        if self.off_preferred() {
            self.failback.wait = self.settings.failback_after;
            self.failback.due = Instant::now().checked_add(self.failback.wait);
        }
    }

    /// When the loop should run [`Actor::on_failback_due`]: while off the preferred seed with
    /// no dial in flight.
    pub(super) fn failback_at(&self) -> Option<Instant> {
        if self.closed || self.joining || self.failback.dialing || !self.off_preferred() {
            return None;
        }
        self.failback.due
    }

    /// Dials the preferred seed off the loop; the answer comes back as
    /// [`Inbound::FailedBack`].
    pub(super) fn on_failback_due(&mut self) {
        let Some(first) = self.preferred_seed().cloned() else {
            return;
        };
        if self.failback_at().is_none() {
            return;
        }
        self.failback.dialing = true;
        self.failback.due = None;
        bump(&mut self.counters.failback_dials);
        let attempt = self.failback.attempt;
        let dialers = self.dialers.clone();
        let identity = std::sync::Arc::clone(&self.identity);
        let timeout = self.settings.dial_timeout;
        let inbound = self.inbound_tx.clone();
        tokio::spawn(async move {
            let channel = dial_one(&first, &dialers, &identity, timeout)
                .await
                .ok()
                .map(Box::new);
            let message = Inbound::FailedBack {
                channel,
                seed: first,
                attempt,
            };
            if let Err(tokio::sync::mpsc::error::SendError(Inbound::FailedBack {
                channel: Some(channel),
                ..
            })) = inbound.send(message).await
            {
                channel.closer.close();
            }
        });
    }

    /// A fail-back dial answered: move to `channel` when it opened one and the link is still the
    /// later seed's; on a miss, wait twice as long (to [`FAILBACK_MOST`]) and dial again.
    pub(super) fn on_failed_back(
        &mut self,
        channel: Option<Box<Channel>>,
        seed: Seed,
        attempt: u64,
    ) {
        let current = attempt == self.failback.attempt && self.failback.dialing;
        if !current || self.closed || !self.off_preferred() || self.preferred_seed() != Some(&seed)
        {
            if let Some(channel) = channel {
                channel.closer.close();
            }
            return;
        }
        self.failback.dialing = false;
        let Some(channel) = channel else {
            self.failback.wait =
                (self.failback.wait * 2).min(FAILBACK_MOST.max(self.settings.failback_after));
            self.failback.due = Instant::now().checked_add(self.failback.wait);
            return;
        };
        let Some(old) = self.link.take() else {
            channel.closer.close();
            return;
        };
        tracing::info!(
            peer = %self.peer_id,
            from = %old.info.remote,
            to = %seed,
            "agentspaces: the first seed answers again; moving the link back to it"
        );
        old.closer.close();
        self.disarm_dial_rounds();
        bump(&mut self.counters.failbacks);
        let link = self.install_link(*channel, seed);
        self.seed_watch.probe_hashes = true;
        self.resume_on(link);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use agentspaces_wire::identity::Identity;

    use super::super::tests::test_actor;
    use super::super::{Actor, Inbound};
    use super::{FAILBACK_FIRST, FAILBACK_MOST};
    use crate::peer::{PeerEvent, Seed};
    use crate::transport::{BoxFuture, Channel, Dialer, TransportError, memory};

    fn tcp(port: u16) -> Seed {
        Seed::new("127.0.0.1", port, "tcp")
    }

    /// A dialer that refuses until told to answer, then hands out one end of a memory link and
    /// keeps the other; it records each dial's seed and time (paused time).
    #[derive(Default)]
    struct Switch {
        answer: Mutex<bool>,
        dials: Mutex<Vec<(tokio::time::Instant, Seed)>>,
        far: Mutex<Vec<Channel>>,
    }

    impl std::fmt::Debug for Switch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Switch")
        }
    }

    impl Dialer for Switch {
        fn schemes(&self) -> &[&'static str] {
            &["tcp"]
        }

        fn dial<'a>(
            &'a self,
            seed: &'a Seed,
            _identity: &'a Identity,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Channel, TransportError>> {
            self.dials
                .lock()
                .expect("not poisoned")
                .push((tokio::time::Instant::now(), seed.clone()));
            let answer = *self.answer.lock().expect("not poisoned");
            let result = if answer {
                let (mine, theirs) = memory::pair("mem", "peer", "seed", None, None);
                self.far.lock().expect("not poisoned").push(theirs);
                Ok(mine)
            } else {
                Err(TransportError::Closed)
            };
            Box::pin(async move { result })
        }
    }

    impl Switch {
        fn dial_times(&self) -> Vec<tokio::time::Instant> {
            self.dials
                .lock()
                .expect("not poisoned")
                .iter()
                .map(|(at, _)| *at)
                .collect()
        }
    }

    /// Runs the fail-back turn at its deadline and hands its answer to the loop, as the run loop
    /// would.
    async fn failback_turn(actor: &mut Actor, inbound: &mut tokio::sync::mpsc::Receiver<Inbound>) {
        let due = actor.failback_at().expect("a fail-back is due");
        tokio::time::sleep_until(due).await;
        actor.on_failback_due();
        assert_eq!(
            actor.failback_at(),
            None,
            "no second dial while one is in flight"
        );
        // The old link's reader and pump report on the same queue: skip what they say.
        loop {
            if let Inbound::FailedBack {
                channel,
                seed,
                attempt,
            } = inbound.recv().await.expect("the dial answers")
            {
                actor.on_failed_back(channel, seed, attempt);
                return;
            }
        }
    }

    /// Linked to the second of two seeds, the peer dials the first 30 s later, and on each miss
    /// after twice the wait, up to 5 min; once the first answers, the link moves to it, the
    /// peer says it reconnected (and never that it disconnected), and no fail-back is armed.
    #[tokio::test(start_paused = true)]
    async fn a_peer_on_a_later_seed_moves_back_to_the_first_once_it_answers() {
        let (mut actor, mut events, mut inbound, _link) = test_actor();
        let switch = Arc::new(Switch::default());
        actor.dialers = vec![switch.clone()];
        actor.seeds = vec![tcp(7000), tcp(7001)];
        let (mine, _theirs) = memory::pair("mem", "peer", "observer", None, None);
        actor.install_link(mine, tcp(7001));
        actor.on_link_ready();
        let up = tokio::time::Instant::now();
        assert_eq!(actor.failback_at(), Some(up + FAILBACK_FIRST));

        let expected = [30, 90, 210, 450, 750, 1050];
        for _ in 0..expected.len() {
            failback_turn(&mut actor, &mut inbound).await;
        }
        let offsets: Vec<u64> = switch
            .dial_times()
            .iter()
            .map(|t| (*t - up).as_secs())
            .collect();
        assert_eq!(offsets, expected, "30 s, then doubling to the 5 min cap");
        assert_eq!(
            actor.current_seed,
            Some(tcp(7001)),
            "still on the later seed"
        );
        assert_eq!(actor.counters.failback_dials, 6);
        assert_eq!(actor.counters.failbacks, 0);

        while events.try_recv().is_ok() {}
        *switch.answer.lock().expect("not poisoned") = true;
        failback_turn(&mut actor, &mut inbound).await;
        let last = switch.dial_times().last().map(|t| (*t - up).as_secs());
        assert_eq!(last, Some(1050 + FAILBACK_MOST.as_secs()));
        assert_eq!(
            actor.current_seed,
            Some(tcp(7000)),
            "moved back to the first seed"
        );
        assert_eq!(actor.counters.failbacks, 1);
        assert_eq!(
            actor.failback_at(),
            None,
            "on the first seed nothing more is dialed"
        );
        let mut said = Vec::new();
        while let Ok(event) = events.try_recv() {
            said.push(event);
        }
        assert!(
            said.iter()
                .any(|e| matches!(e, PeerEvent::Reconnected { .. })),
            "{said:?}"
        );
        assert!(
            !said.iter().any(|e| matches!(e, PeerEvent::Disconnected)),
            "{said:?}"
        );
    }

    /// A peer linked to its first seed, or with one seed, never dials for a fail-back.
    #[tokio::test(start_paused = true)]
    async fn a_peer_on_its_first_seed_dials_nothing() {
        let (mut actor, _events, _inbound, _link) = test_actor();
        actor.seeds = vec![tcp(7000), tcp(7001)];
        let (mine, _theirs) = memory::pair("mem", "peer", "seed", None, None);
        actor.install_link(mine, tcp(7000));
        actor.on_link_ready();
        assert_eq!(actor.failback_at(), None);
    }

    /// A fail-back answer that comes after the link changed is closed unused: the peer stays on
    /// the link it now holds.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_after_the_link_changed_is_dropped() {
        let (mut actor, _events, mut inbound, _link) = test_actor();
        let switch = Arc::new(Switch::default());
        *switch.answer.lock().expect("not poisoned") = true;
        actor.dialers = vec![switch.clone()];
        actor.seeds = vec![tcp(7000), tcp(7001), tcp(7002)];
        let (mine, _theirs) = memory::pair("mem", "peer", "a", None, None);
        actor.install_link(mine, tcp(7001));
        actor.on_link_ready();
        let due = actor.failback_at().expect("armed");
        tokio::time::sleep_until(due).await;
        actor.on_failback_due();
        // Meanwhile the link moves to another later seed (a loss and a redial).
        let (other, _far) = memory::pair("mem", "peer", "b", None, None);
        actor.install_link(other, tcp(7002));
        actor.on_link_ready();
        let answer = loop {
            if let Inbound::FailedBack {
                channel,
                seed,
                attempt,
            } = inbound.recv().await.expect("answer")
            {
                break (channel, seed, attempt);
            }
        };
        actor.on_failed_back(answer.0, answer.1, answer.2);
        assert_eq!(actor.current_seed, Some(tcp(7002)));
        assert_eq!(actor.counters.failbacks, 0);
        assert!(
            actor.failback_at().is_some(),
            "the new link's own fail-back is armed"
        );
    }
}
