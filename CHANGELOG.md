# Changelog

All notable changes to AgentSpaces for Rust. The crates share one version,
which follows the AgentSpaces core.

## Unreleased: 0.8.0

- **An act's own time (SPEC §7.5a draft; srad/authorization.md D65, 2026-12-15; at parity with Java).** A grant counts for an act when it is live on the judge's clock, or when it names a role and was live at the act's own time, strictly before now (`warrants::counts_for`, Java `WarrantRules.countsFor`); a revocation (no roles) counts for no act. `WarrantsIndex::judge_act` takes the act's time (`judge` is `judge_act` with none); a replica judges a merged entry at its record's `issued`, a renewal at its lease stamp, a completion at its held claim's `stamp`, and a merged take claim at its own `stamp`; local acts are judged as they happen. So a party's earlier entries and takes still merge at a replica that hears them after its grant ended. `tests/golden.json` re-copied from `agentspaces-spec` (five `act` cases; the golden coverage gate skips the new connector vectors). Tests: `every_act_case_counts_the_grant_by_the_acts_own_time`, `an_ended_grant_counts_for_acts_before_its_end_and_a_revocation_for_none`, `an_ended_grant_counts_for_acts_stamped_before_its_end_and_a_revocation_for_none`. The wire is unchanged.
- **A displaced holder's completion is judged by the warrants (SPEC §7.4 rule two; D65; at parity with Java `noteOutbidCompletion`).** In a warranted group a replica that merged the better claim and then hears the displaced holder's completion notes it (so its own take acknowledges it) or counts it as a duplicate only when that holder may take the entry, judged at the displaced claim's own `stamp`, after the revocation check (`Actor::warrants_admit_displaced_completion`, called from `note_outbid_completion`, which `judge_displaced` also reaches). An unadmitted holder's completion is no evidence: neither noted nor counted. A legacy group is unchanged; the wire is unchanged. Tests: `an_unadmitted_displaced_holders_completion_is_no_evidence` (red before), `an_admitted_displaced_holders_completion_is_noted_judged_at_its_claims_stamp` (red when judged at now instead of the claim's stamp).
- **PDT refs at parity with Java, Python, TypeScript and Ruby (registry AS-081, AS-113; 2026-12-14).** `agentspaces-pdt` `refs.rs`, each change with a test in `tests/refs.rs` that failed before it:
  - **A writer cancels a version of its own that another writer superseded.** It withdrew only what its own swaps superseded, so such a version stayed live, renewed, for the life of the process. The tick now follows Java's `Refs.cancellable`: an own head below the lowest common base of the held heads (a live head still expected bounding it from below) goes the grace after it became superseded, oldest first, parent before child. An own head no longer live is forgotten. Test: `a_version_another_writer_superseded_is_cancelled_by_its_writer_after_the_grace`.
  - **The last loaded version.** While every live head is still loading, `heads`, `deref_map` and the read `swap_map` starts from answer the last heads a read found loaded (`RefState.loaded_heads`), else the latest version held, and the empty value only when none is held (SPEC §9.4). Tests: `a_read_answers_the_last_loaded_version_while_every_live_head_is_still_loading`, `a_reader_that_never_loaded_a_version_still_reads_the_empty_value` (a guard, green before too), `a_swap_while_the_newer_version_loads_continues_from_the_last_loaded_version`.
  - **Every head recorded as it arrives.** A ref opens a space watch on its first look and records each head event's entry, live or not, with its inline nodes (Java's `toHead` on each head event), so a version written and cancelled between two reads is known by its record and a merge walks past it with no chain fetch. Test: `a_version_written_and_cancelled_between_two_reads_is_known_from_its_record` (before: the merge took a head whole).
  - **One failed chain batch per merge.** After a chain-node fetch fails, the rest of that merge's walk reads what it holds (Java's `ChainReader`), so a merge costs one load timeout, not one per missing node. `RefStats.chain_fetches` counts the fetches. Test: `a_merge_stops_fetching_chain_nodes_after_the_first_failed_batch` (before: 2 fetches, after: 1).
  - **The tick never waits behind a read.** `Pdt::tick` passes over a ref a read holds (`try_lock`) and tends it on the next tick. Test: `the_tick_passes_over_a_ref_a_read_holds` (before: the tick waited the read's load timeout).
- **Fix: a parent version goes before its child (SPEC annex H, the cancel order; the Java fix of 2026-12-14).** `agentspaces-pdt` withdrew a head its own swap superseded once the grace passed, while the parent it was written over could still be live under another writer (a Rust writer then withdrew only what its own swaps superseded; the parity entry above makes it cancel whatever any writer superseded); the parent was then a head again on every member. A superseded head now waits while a version it supersedes is live (a live entry whose root it lists in `base`, with a smaller `seq`), oldest first within a tick; `Own` keeps the head's `base` and `seq`. Test: `tests/refs.rs` `a_successor_withdrawn_before_its_superseded_parent_leaves_no_parent_as_a_head`, red before the fix.
- **Read secrecy for `closed` spaces (SPEC §7.5a, §5.3; srad/authorization.md D29, D29a to D29j).** In a warranted group a peer serves a `closed` space only to a peer that reads it (its peer subject, a proved delegation or any of its agents holds `read <space>` or `read *` without a kind, or `take` on it, D29g; `WarrantsIndex::peer_reads`, `peer_writes`), by the pair's `Serving` (`FULL`, `COLLECT`, `DELIVER`, `NONE`), on every path this peer has: its rounds and pulls, its answers to an opening, a `want`, a text digest, a fetch by ids, a trie audit and a relayed displaced-claim `DIGEST`, its probe answers (none across a relay), its rumors (published, forwarded, pushed to its seed), every frame it hands a relay (D29c, else counted unroutable), and payload blocks and the content swarm's pieces, manifests and tree roots (D29d). A writer without read is a drop box (D29b): it pushes its own entries and gets only acknowledgements, named by the hash of the state it wrote (D29i). A peer that neither reads nor writes a closed space opens no replica of it once the book counts (`attach`, counted `no-read`). An agent's reads, gets, take candidates and watches on a closed space are judged per agent (D29h). Counted in `PeerCounters::secrecy` (`withheld` by the Java kinds, `pushes_skipped`, `unroutable_by_stream`, `drop_box_answers`). A legacy group, and every space that is not `closed`, is served exactly as before; no frame, field, hint or vector changes.
- **A smaller, faster test build.** Each crate's integration tests are one test binary, `tests/integration.rs`, with every file under `tests/` a module of it: one binary per file linked the whole dependency stack once per file (113 test executables, now 25). Run one file with `cargo test -p <crate> --test integration <file>::`. Debug builds keep line tables only (backtraces still name the file and line) and dependencies carry no debug info. The derive macro's tests and compile-fail cases moved to the `agentspaces` crate, which re-exports the macro: as dev-dependencies of a proc-macro crate they built a second copy of `agentspaces` and its dependencies. A clean `cargo test --workspace --no-run` writes about 3 GB of `target/` instead of 7.3 GB and takes about 40 s instead of 65 s.
- **One feature set for shared dependencies.** `serde`, `serde_json`, `tokio` and `tracing-subscriber` come from `[workspace.dependencies]` with one feature list each, so every crate builds them alike: `agentspaces-wire` now builds `serde_json` with `preserve_order` (as its tests already ran), the library crates' `tokio` includes `fs`, `io-std` and `process`, and `aspace` keeps `agentspaces-mcp`'s default `schemars` feature.
- **The fleet model service and session log.** `agentspaces::models` has the records of the Java model service as typed entries under their Java schema names (`ModelRequest`, `ModelResponse`, `ModelChunk`, `ModelCancel`, `ModelAttempt`, `ModelUsage`, `ModelUsageTotal`, `ConversationSnapshot`, `SessionRecord`, `SessionEventRecord`, `SessionLock`, and the nested `Wire*` records); all 11 vectors of the Java `wire-golden.properties` round trip byte for byte. `ModelClient::chat` calls a model another peer serves (a trusted issuer's response, taken and retired); `ModelClient::stream` assembles the chunks by `seq` within an attempt, starts over on a higher attempt, delivers text and reasoning deltas, and writes a `ModelCancel` on cancel, drop, or timeout. `ModelServer` serves named models with the host's functions (attempt stamps, take renewal at a third, chunks with the last marked, a cancel stopping the model, error responses naming the failure). `agentspaces::sessions::Sessions` keeps the session log under the Java stores' lock: `append`, the active view after the newest compaction boundary, `events`, `delete`, and `turn`. A reply handed back as the next message keeps its reasoning and provider payload. Example `model-wire-peer` is the interop peer the cross-language test drives (`model-wire-peer <seed host:port> <founding>`, JSON lines).
- **`aspace seed --http` reads the whole request head (fix).** The beacon server answered the first read of a request alone, so a client whose request line arrived in pieces (the test's own `write!`, which writes each formatted piece, under load) got a 404 with no body, and `seed_beacon` failed about 1 run in 4 workspace runs with "EOF while parsing". It now reads to the head's blank line (4 KiB, 5 s). `seed_beacon` also sends a request in two writes 50 ms apart and expects the document.
- **Interop audit tests no longer flake.** `rust_asks_java_and_reconciles_by_the_audit` refused any `fingerprint-mismatch`, but its own write reaches the Java node by push while the Rust peer descends it, and SPEC annex I.6 drops, counts and re-asks such an answer; it now accepts a mismatch only when a later round asked again. New spoiler test `a_set_that_moves_mid_descent_still_converges_by_the_audit` keeps the set moving through the descent. The other rare failure, `java_asks_rust_and_reconciles_by_the_audit`, was a Java node bug (a newcomer round before the card's hints were read), fixed in core `agentspaces-peering`.
- **Workers carry the reply tag (SPEC §10.6, v0.1.39).** A take's answer carries its input's `aspace.reply`, on the completion and on every entry of a fork, unless the handler's `Reply` set it.
- **Reply and caller-peer tags on remote calls (SPEC §10.6).** `RemoteActions::invoke` writes every input with
  `aspace.reply=<random hex>` and `aspace.caller-peer=<this peer's id>` (`REPLY_TAG`, `CALLER_PEER_TAG`). A result
  that carries a reply tag answers the call only when the tag is the call's; one without is correlated as before. A
  served Spring AI Agent copies the reply tag back, and takes cancels and answers for the run only from the caller's
  peer or its own replicas. The Java fleet agent and the Python, TypeScript and Ruby helpers do the same.
- **Example `desk-peer`.** The Rust peer of the Spring AI Agent polyglot desk (agentspaces-springai
  `examples/springai-agent-polyglot`): it serves the desk graph's `coach` branch and calls the desk.
- **Join requests.** `aspace join-request <workspace-url> --group <id>` asks a personal workspace to admit
  this keystore's peer to an invite group, prints the verification code, waits for the owner, and keeps
  the credential. `agentspaces_bootstrap::join_request` does the asking for any Rust client.
- **Kept credentials.** `keystore::save_credential` and `load_credential` keep a join credential under
  `<keystore>/credentials/<group id>` (0600; a file others may write is ignored), and
  `Config::peer_config` presents it as the `aspace:join` hint when the peer joins that group with no
  invite key. `aspace` no longer refuses an invite group when such a credential is presented.

## 0.7.0 (2026-11-28, with AgentSpaces 0.7.0)

The first release: a Rust fleet member, the `aspace` command, and an MCP
gateway, on wire version 3 as SPEC v0.1.33 defines it, with the timing and
loop rules of SPEC v0.1.36 and v0.1.37, the content swarm, persistent data
trees, and the `spacewalk` file-share command. Not on crates.io: build
from a clone (`cargo install --locked --path crates/aspace` for the
command). The crates go with the AgentSpaces 0.7.0 release of 2026-11-28,
but their `Cargo.toml` still reads 0.5.0 and nothing is published.

The peer joins a fleet through a seed, any AgentSpaces peer that listens, such
as a Java node or another Rust peer: started with listeners, a Rust peer is a
listening member (a hub) that others link to, so Rust peers form a group with
no other implementation in it. `aspace seed` is that member from a shell, and
the quick start needs no JDK.

### Wire rules and interop

The Rust peer agrees with the Java reference node byte for byte:

- **CBOR as Jackson writes it.** Maps are indefinite-length in field order,
  and a map-valued field a signature covers is in canonical key order.
  Arrays and byte strings are definite with minimal heads. Every float is a
  64-bit double. A text longer than 3,996 UTF-16 units is chunked exactly as
  Jackson chunks it. Big integers and decimals use tags 2, 3, and 4 as
  Jackson writes Java's `BigInteger` and `BigDecimal`.
- **One encoding per value.** The decoder reads a network document only in
  that encoding: shortest heads, distinct text keys, no trailing bytes, at
  most 64 levels, and at most the 8 MiB frame cap. It refuses everything
  else without a panic.
- **Golden vectors.** 203 of the specification's 293 golden vectors are
  tested (Java's space state and claim hashes, which a listening peer's
  digests name, among them), and all 57 hostile inputs among them are
  refused, each for its own rule. The other 90 cover features this release
  does not have: DTLS, WebRTC, the ordered log, persistent data trees, the
  content swarm and its `pdt` level, connectors, and the multicast beacon.
  The delegated join-credential vectors match too.
- **The wire encoding vectors.** All 205 vectors of SPEC annex I (frames,
  space deltas, refs, signed peer advertisements, documents, and beacon
  documents) get the verdict the vector names.
- **Real Jackson.** Long-text vectors recorded from Jackson
  (`interop/jackson-vectors`) are checked in both directions.

The cross-language suites prove the rest against running programs:

- **The Java reference node**, through a scripted Java seed (listening, or
  dialing a Rust listening peer and taking part through it): membership over
  `tcp` and attested `tls`, writes, takes, and completions crossing both
  ways, take races and crashed takes, agent-attested writes, watches, long
  texts, AgentCards admitted by Java's discovery, Java invoking a Rust
  action, and Rust calling a Java agent.
- **Example 02's Java research fleet** (example 32), over `tcp` and `tls`.
- **The Python, TypeScript, and Ruby clients around a Rust seed**: `aspace
  seed` listens, and the three clients (each through its public API,
  `interop/clients`) and a Rust peer join it, over `tcp` (the group joined
  by id, its founding fetched and verified) and over `tls` with required
  attestation. Each writes tasks, all four race to take them (each task
  completed exactly once), every result is read by the peers of the other
  languages, and a watch in each language hears the others' writes and
  completions.
- **Independent MCP clients:** the official TypeScript SDK and the Ruby
  `mcp` gem, over stdio and Streamable HTTP.

### SPEC v0.1.29 to v0.1.33

What a dial-only member of layers 0 to 3 must do, brought up to SPEC v0.1.33:

- **The wire encoding (SPEC §9.1, §9.2).** Every carrier read from the
  network decodes under its record schema of annex I and is refused unless
  re-encoding what was decoded gives back exactly the bytes received: frames
  and every frame body, space deltas and pulled sync deltas, stored and peer
  advertisements, signed revocations, and session hellos. An unknown field, a
  field out of order, a wrong-typed field (no coercion), or a null where the
  record omits the field makes the carrier undecodable; the peer drops it,
  counts it (`deltas_undecodable` for a space delta), and strikes nobody. A
  frame of an unknown kind no longer decodes. A bare frame on an attested
  link writes its key and signature as null, as Java does.
- **The clock (SPEC §7.3, §7.4, §9, §11a.4).** A stamp has one canonical
  text, and every other text makes its carrier undecodable. A counter above
  65,536 is refused at every merge point: such a frame is dropped and
  counted, and such a state or claim is refused after its signatures
  verify, counted once per distinct signed content under a cache of 4,096
  keys. The clock carries into the next millisecond instead of saturating,
  never repeats a stamp, clamps a merged stamp one millisecond inside the
  drift ceiling, and refuses a node it cannot stamp with. The frame filter
  runs in the specification's order with the 5-second skew margin. A state
  or claim stamped past the ceiling waits as deferred, and one stamped an
  hour further out is refused; an agent-signed state's `signedAt` meets the
  same rule, and a certificate bounds a space's records, claims, and
  `signedAt` by its validity window alone. The peer reports the seven stamp
  counters under Java's names, and the far-past contest rule uses Java's
  200 ms settle window.
- **The AppCard revision (SPEC §6.1a, §6.1b, §6.3).** An AppCard's `kind` is
  `peer`, `fed`, `gateway`, or `assembled`, and `host.signOn` is `idp` or
  `none`; `origin` and `formats` follow their grammars; a card above 65,536
  bytes may travel as a stub whose parts sit in a content-swarm document,
  and the stub's reference and placeholders are checked when the card is
  read. The peer advertises `wire.appcard=2`, writes no gated field into its
  own cards, counts a card it publishes inline past the spill threshold, and
  reads a content store's asset card. Its advertisement cache holds 8,192
  advertisements and 32 MiB of encodings and counts what it refuses.
- **The beacon document (SPEC §9.1).** A signed document must arrive as
  exactly its canonical JSON, with its signature and key in padded standard
  base64, and every member must hold Java's type, signed or not. The signed
  bytes escape a character past U+FFFF as Java does.
- **Agent ids (SPEC §9.2 R5).** A local name holds no `:`.
- **Java interop** runs against the AgentSpaces 0.6.0 core.

### Content swarm, persistent data trees, and `spacewalk` (2026-11-19 to 2026-11-21)

A Rust member now shares files with a Java member
or the Groovy console both ways.

- **Values and the level-1 wire in `agentspaces-wire`.** `agentspaces-wire::pdt`
  holds CIDs, nodes, the CHAMP map and set, the vector, FastCDC, the blob
  (a prolly tree with a streaming writer), `PRef`, and `vg` chain nodes.
  `agentspaces-wire::content` holds `Manifest`, `Holding` and the level-1
  content messages under the annex I.1a schemas. Every level-1 `pdt_*` and
  `content_*` golden vector passes byte for byte.
- **The tree exchange in the peer (`agentspaces::content`).** `Content` runs
  over a started `Peer`: it publishes the content-swarm advertisement with
  `trees` = `"1"`, answers `NODE_WANT` and `TREE_WANT`, keeps one leased
  `Holding` per held tree root in the `content` space, and fetches trees
  from several sources, verifying every node by its CID.
- **The piece exchange.** `PieceStore`, `MemoryPieces` and `FilePieces`
  (resumable, with a quota), `publish_file` and `fetch_artifact` (rarest
  first, a window of 2 growing to 16, endgame, hash check and strike),
  and `MANIFEST_WANT`. The `aspace` command gains `put [--in-place]
  [--exit]`, `get -o FILE` and `content ls [--json]`.
- **Refs (new crate `agentspaces-pdt`).** `Pdt` over a started `Content`,
  with `map_ref`, `set_ref` and `tree_ref`. A ref reads the live `PRef#v1`
  heads of its name, merges them key by key against their common base, and
  swaps with an inline delta of up to 32 KiB. Own heads renew at half life.
- **The file share.** `agentspaces-pdt::files::FileShare` publishes, lists,
  downloads and withdraws files the way the Groovy console's Add to space
  does (a `file-share` tree ref and a `SharedFile` record). A download
  checks the path and size, writes a temporary file then renames it, and is
  never executable. `FileNodes` is a durable node store, one verified file
  per node.
- **`spacewalk` (new crate).** A two-pane terminal UI (ratatui over
  crossterm) and the commands `spacewalk ls [--json]`, `put [--exit]`,
  `get [--overwrite]` and `rm`. It joins by `--beacon URL` (a signed
  document is checked), logs to `--log FILE`, keeps a durable store under
  `--store DIR`, and opens a space picker when no space is named. It warns
  when a link is unencrypted.
- **Interop tests** under `ASPACE_INTEROP_REQUIRED=1`: trees, refs, the file
  share and artifacts, each both ways against a Java node.
- **Not built.** A `linear` swap (refused by name), the fork check before a
  superseded head is withdrawn, retention and node collection, lazy follow
  and eager push; `payloadRef` content roots and escalation above 4 MiB,
  the AppCard spill fetch, collections, group-key sealing per piece, and
  requests for a range below a piece.

### SPEC v0.1.36: timing and loops

No frame, field, hint, or vector changed; these are the behaviours SPEC
v0.1.36 restates in time and the reference node's loop changes a peer can
observe.

- **The settle guarantee's pairing (§7.4).** A peer whose holder keeps the
  better claim remembers, per entry and bounded, the claims it displaced and
  the completions it dropped for want of their claim, and pairs them from any
  frames; a displaced holder that completed offers its claim again (at once,
  then no sooner than 1 s, 2 s, 4 s, ... after the previous offer, six offers
  at most). `PeerCounters::displaced_reoffers` counts the offers.
- **Due work, not fixed ticks.** The listening role's housekeeping runs when
  its earliest concern falls due (a 15 s backstop, with a missed-wake count in
  `ListenCounters`); the watch sweep runs at the earliest lapse it tells; a
  lone listening peer's rounds back off like an idle one's, and the first
  activity asks for a round at once; the content swarm and the persistent
  values' ticker sleep to their next renewal while idle.
- **Time.** Local periods run on the monotonic clock (the audit's timeouts
  included). A push subscription's lease is one of them: it is judged on
  `Clock::local_ms` (new, defaulted to `now_ms`; the system clock reads the
  monotonic clock), so a laptop sleep or a forward NTP step lapses no
  subscription, where it used to lapse every one at once.
  `Subscription::expires_at_millis` still reads in wall time. A wall-clock step
  re-anchors the wall deadlines, and a forward step past the 30 s keepalive (a
  suspend) re-introduces the peer at once (`PeerCounters::wall_steps`,
  `resumes`). A changed card or self-advertisement is issued at least a
  millisecond after the last one under its id.
- **Loop health.** `Peer::loop_health()` reads the loop's heartbeat, which a
  watchdog thread per process checks every 2 s for slow and wedged turns and
  missed deadlines (it nudges the loop); a panicking turn is contained and
  counted. The same thread watches for a wall step and nudges every loop, so a
  peer back from a suspend reads it within 2 s rather than at its next
  deadline.
- **The TTL floor.** A configured card TTL, holding lease, or head lease under
  60 s warns, and refuses under `AGENTSPACES_TTL_STRICT=true` unless
  `AGENTSPACES_TTL_OVERRIDES` names it (`agentspaces::ttl`).
- **A silent seed is left.** When nothing has come over the dialed link for
  45 s (1.5 times the 30 s keepalive bound), the peer sends its seed a `PING`;
  when the link is still silent at the 2 s ping timeout, it closes the link and
  redials, another seed first, instead of waiting minutes for TCP to give up
  (`PeerCounters::seed_pings`, `links_silent`). Bytes of a frame still
  arriving count as an answer (`FrameReceiver::progress`), so a large frame on
  a slow link is no dead seed. A wake from a suspend asks the seed at once, and
  a peer waiting out a reconnect pause dials again at once.
- **A dial-only peer answers its seed's `DIGEST`.** Its own rumors lost on
  its only link are repaired when the seed's anti-entropy round reaches it.
  Only the seed's own `DIGEST`, read directly off the dialed link, is answered;
  a relayed one, or another member's forwarded copy, is ignored and counted as
  before, so no other member can make the peer upload.
- **One redial table.** After a round of dials in which no seed answered, the
  next round waits 5 s, 10 s, 20 s, 30 s, then 5 s again (the steps are 1, 2,
  4 and 6 times `reconnect_interval`), each spread at random by ±10 % so peers
  that lost the same seed do not redial in lockstep. A link that held for
  `reconnect_interval` (5 s), whatever it carried, starts the table over when
  it is lost and is redialed at once; a link lost sooner is a quick drop and
  counts as a failed round. A wake from a suspend starts the table over: with
  no link it redials at once, with a link it pings the seed (a PING already
  waiting is not sent again) and fails over at once, however young the link,
  when no answer comes within the 2 s ping timeout. This replaces the fixed
  `reconnect_interval` between rounds (owner decisions of 2026-11-23, the same
  rules in every client).
- **Seeds dialed concurrently.** A join and each redial round dial their seeds
  at once, staggered 250 ms apart in list order (RFC 8305), with the seed just
  lost last, at most 16 in flight, and the first to answer wins (the others
  are cancelled and a late connection is closed): a dead first seed costs a quarter
  second, not its connect timeout, while a list of live seeds still links to
  the first.
- **A listening peer rounds with dial-only links.** Its periodic anti-entropy
  partner is drawn from every member it holds a link to (as the reference node
  draws from its view), not only from members that name `view`. One round per
  period either way, so a dial-only member's own rumors lost on its link reach
  a Rust seed too, with no extra rounds.
- **Targeted rounds toward displaced holders.** While one of this peer's
  holders holds an entry's winning claim and the entry is still present, each
  holder that claim displaced is sent an anti-entropy round of its own (the
  usual `DIGEST`): at once, then 1, 2, 4, 8 and 16 s after the one before, at
  most six, on the monotonic clock, ending once the take is no longer open
  (`PeerCounters::displaced_pull_rounds`). A displaced holder's completion may
  have only one source, so the winner learns it within one round instead of
  waiting for its periodic round to pick that holder (owner decision 4 of
  2026-11-23, as the reference node).
- **A peer never gives up redialing.** The reconnect window ends nothing: a
  whole window without a link is said once per window
  (`PeerEvent::Unreachable`, `PeerCounters::windows_lapsed`) and a join
  waiting for its seed is answered `NotConnected`, while the redial goes on
  until the peer is closed; a wake after any outage redials at once.
  `PeerEvent::GaveUp` is no longer sent and is kept for one release. The
  `aspace` residents (daemon, MCP gateway, worker) therefore run on through an
  outage (owner decision 3 of 2026-11-23).
- **One set of redial counters.** `PeerCounters::wake_pings` (the
  `seed_pings` sent on a wake), `seed_dials` (seed dials started) and
  `late_seed_channels` (channels that answered after another seed won, closed
  unused), beside `seed_pings`, `links_silent` and `resumes`: the names every
  client keeps (owner decision 4 of 2026-11-23).
- **A take context renews only while its agent is bound.** Once the agent is
  revoked, abandoned past a stop's grace, or every loop ended,
  `TakeContext::renew` refuses from every clone (`TakeContext::renewable`), so
  a handler that renews its own take from a task it spawned cannot keep the
  entry after its agent is gone (as the reference binder).
- **A wake re-checks held takes.** The keepalive's period runs on the
  monotonic clock, the take's lease on wall time; on every wall-clock step the
  peer sees, `keepalive` re-checks the hold at once: a hold still running is
  renewed now, and one that lapsed while the host slept renews no more. Its
  handler's result is late: nothing is completed, and `Bound::late_takes`
  counts it (owner decision 5 of 2026-11-23).
- **When a take has lapsed.** A take has lapsed once its claim is no longer
  its holder's at its epoch on this peer's replica (a better claim displaced
  it, or the entry was completed or withdrawn) or its wall-time lease has
  passed (`TakeContext::lapsed`); a result arriving after that completes
  nothing and is counted in `Bound::late_takes`, the name every implementation
  counts it by (owner decision 2 of 2026-11-23).
- **A dial-only displaced holder answers the winner's round.** A `DIGEST` a
  relay carried to a dial-only peer from a member other than its seed is
  answered as the core answers it: only for the spaces where the peer holds a
  claim made here that a better claim displaced, with or without its
  completion, and with only those entries (each displaced claim, and the
  entry's state where the asker lacks it); `hashes` draw `want`, `digests` a
  `PULL_RESP`, and `ids` and `tree` nothing. Another completion of its own
  work draws nothing. All of it is under an answer pace of its own per asker, 16 at once and 4 a
  second, apart from the seed's (`PeerCounters::displaced_digest_answers`,
  `relayed_answers_paced`), so one member flooding such rounds starves neither
  another winner's nor the seed's; the seed's own `DIGEST` is answered as
  before. A winner whose claim displaced a dial-only holder learns that
  holder's completion from its targeted round (owner decision 1 of
  2026-11-23).
- **A frozen process is a wake.** A loop wake more than 30 s past its
  deadline with no wall-clock step (SIGSTOP, a long collection or VM pause),
  or the process watchdog's own tick that late, is a wake as a suspend is
  (`PeerCounters::late_wakes`, also counted in `resumes`): the seed is PINGed
  again with a fresh answer window, held takes re-check at once, and a
  listening peer probes each member whose link the freeze left silent past
  the idle timeout and judges it only after the answer window
  (`ListenCounters::wake_probes`), so the freeze drops nobody. After any wake
  a dial-only peer re-pulls the view naming only the cards still live, and
  until the answer (or 11.25 s) keeps a member whose card lapsed only while it
  was away in the per-entry horizon's view, as lacking the hint
  (`PeerCounters::view_reprobes`). The watchdog's check after such a tick
  judges no loop (owner decision 3 of 2026-11-23).
- **The dead-link rule on every dialed seed link.** A listening peer that
  also dialed a seed watches that link by the same 45 s and 2 s rule as a
  dial-only peer (owner decision 5 of 2026-11-23).
- **A dial-only idle member for the mixed idle run.**
  `cargo run --example idle_member -- HOST PORT FOUNDING` joins through one
  seed over TCP, names it in `relay.via`, stays idle, and answers `view`,
  `counters` and `quit` on standard input.

### `agentspaces-wire`

The protocol core, with no I/O, no threads, no async runtime, and no clock of
its own. Callers pass bytes and time in and take frames and judgments out.

- The CBOR codec above, plus a lenient decoder for older writers.
- PeerIDs, GroupIDs, and SpaceIDs; Ed25519 peer identities; subordinate
  agent identities and their certificates.
- A `CryptoPort` for every signature, hash, key derivation, and random byte,
  on RustCrypto by default (`ed25519-dalek`, `x25519-dalek`, HKDF, HMAC, and
  SHA-256). A host may install another.
- Founding documents and the receiver's checks, so a peer can join by
  GroupID (`aspace://<group-id>`).
- Hybrid logical clock stamps, envelopes, frames, and a frame filter that
  drops stale, far-ahead, and replayed frames.
- Peer advertisements, AgentCards with declared actions, and AppCards.
- Space records, state transitions, take claims and their lattice, and the
  space fold.
- Revocations of peers, agents, agent keys, and join credentials.
- The filter grammar (`qty>1`, `region in eu,us`) and Java's matchers.
- Seed endpoints, beacon documents, founder-issued and delegated join
  credentials, the session-attestation handshake, and the QUORUM vote
  tally, as pure functions.
- The serving half of anti-entropy (`serving`): the digests and deltas of a
  space (Java's state and claim hashes, checked against the golden
  vectors), the advertisements, the revocations, and the membership view.
- Private keys are wiped on drop and print as `<redacted>`.

### `agentspaces`

The fleet member on Tokio.

- **`Peer`**: joins a group through a seed over `tcp`, or over `tls` 1.3
  with channel certificates (an identity-endorsed key, no CA). It answers
  membership probes, also through relays, re-leases its advertisement, folds
  replicated state, verifies every signature, refuses revoked members, and
  redials a lost seed. Its caches and queues are bounded, and it counts what
  it drops.
- **Payloads over 64 KiB** travel as content-addressed blocks, fetched from
  the writer or another member that holds them.
- **The Space API** (`Fleet`, `Space`): leased `write`, `renew_write`, and
  `cancel`; `read`, `read_all`, and `get`; an exclusive `take` under the
  claim lattice, with `complete` (with or without a result) and `renew`;
  `watch` (written, taken, completed, expired, reappeared); and `notify`.
- **Typed entries**: `#[derive(Entry)]` types are written as Jackson writes
  the equivalent Java record, and read back with `read_typed`, `take_typed`,
  `watch_typed`, and `notify_typed`. A `Registry` keeps entries of unknown
  schemas as values.
- **A JSON bridge** for payloads, with tagged forms (`$int`, `$decimal`)
  where CBOR holds more than JSON.
- **A blocking facade** (`agentspaces::blocking`) for code without an async
  runtime.
- **Workers**: `fleet.agent(name)` binds `take` and `notify` handlers under
  the agent's own identity, so its work reads as `AGENT_ATTESTED`. It
  publishes an AgentCard with its declared actions and refreshes it every 5
  minutes. `ctx.keepalive` renews a take while a long call runs, a failed
  handler lets the take lapse for another worker, and a stop waits out a
  grace period.
- **Remote actions and `FleetCatalog`**: the actions on live, verified,
  unrevoked cards, invoked by writing the input and awaiting the correlated
  result. Replicas fold into one offering, clashing names take a stable
  `_<8 hex>` suffix as every AgentSpaces gateway names them, and no card can
  take another offering's name.
- **Configuration**: the `ASPACE_*` variables over the shared fleet YAML
  (`~/.config/agentspaces/fleet.yaml`) that the Java, Ruby, and Node hosts
  read. A plaintext seed on a host that is not loopback is refused unless the
  profile is `dev-local`.
- **A listening configuration** (`Overrides::listening`): no seed is
  required, and the listeners come from `--listen`, `ASPACE_LISTEN`, or the
  file's `agentspaces.bind` as the Java starter spells it (a bare
  `host:port` listens on `tls` under `mtls` and on `tcp` under
  `dev-local`; default `127.0.0.1:7700`), with what they advertise from
  `--advertise`, `ASPACE_ADVERTISE`, or the file's `advertise`. A plaintext
  listener outside loopback needs `dev-local`, an advertisement must name a
  listener's scheme when there are several, and every refusal names its
  flag, variable, or key. A group's `membership` (`open`, `invite`) is
  read. A dial-only configuration never reads any of these, so a fleet file
  shared with a Java node that listens never makes a visitor bind.
  `Config::peer_config` binds the listeners of a listening configuration.
- **Invite keys in the configuration** (`--invite`, `ASPACE_INVITE`):
  `Config::peer_config` signs the peer's PeerID under the key's delegation
  and presents it as the `aspace:join` resource hint (SPEC §5.1). With no
  group named, the invite names the group (joined by id); an invite of
  another group than the one named is refused; no refusal shows the key's
  secret. A group the peer founded itself is a configuration layer too
  (`Overrides::founded`).
- **Listening** (`PeerConfig::listen_on`, `Fleet::listen`,
  `Peer::listen_addrs`): a peer started with `tcp` or `tls` listeners
  accepts links and serves the members on them as a hub. It admits a
  newcomer from its own signed introduction under the group's policy
  (`OPEN`, or `INVITE` with a founder-issued or delegated credential,
  refused once revoked; SPEC §5.1), answers with its own introduction and
  the live members' advertisements, and admits nobody from a third party's
  copy. Only an admission spends the admission bucket (a stranger's other
  frames count against its own link), nobody is admitted while a join by
  GroupID waits for its founding, a credential is judged only in the wire
  encoding of its record (so its revocation holds), and an evicted member
  loses every link it owns. A member owns at most four links and hears
  each rumor once, and at the link bound a new link takes the place of the
  oldest one nobody introduced itself on. It forwards each rumor once to
  its other links (what waits for the seed's link is bounded by bytes,
  apart from its own held writes) with the hop budget clamped to 6,
  answers DIGESTs with PULL_RESPs in Java's formats for the view, the
  advertisements, the revocations, and the spaces it replicates
  (the configured ones and every space it hears of, bounded in count,
  entries, and bytes), and runs its own anti-entropy rounds with idle
  backoff. It fetches the payload blocks of replicated entries (so a writer
  may leave once the hub holds the block) and serves them, relays
  RELAY_FRAMEs to its members in the one-hop and path forms, relays
  PING_REQs, and supports SPEC §5.6's required attestation. Links,
  admissions, members, rumor memory, per-link backlogs, inbound bytes,
  pulls, and fetches are bounded, and everything dropped is counted
  (`PeerCounters::listen`).
- **Founding**: `group::found` and `group::found_or_load` found a group
  with a signed founding document and keep it beside the keystore, so a
  listening founder restarts with the same GroupID and serves
  `aspace://<group-id>` joins (a group founded from text serves none).
  `group::load_founding`, `founding_policy`, `founding_name`, and
  `MembershipPolicy::parse` read one back.
- **Draining** (`Peer::drain`): a listening peer stops accepting links and
  waits, bounded, until its links have handed what they queued to their
  transports, before it closes.
- **The membership view on a new link**: a member back on a new link (a
  visitor run again, a member that restarted) hears the live members'
  advertisements again, as a newcomer does, paced by its answer bucket.
- **A byte bound per space** (`PeerConfig::space_max_bytes`, 256 MiB by
  default) beside the entry bound.
- **The keystore**: the directory layout Java, Python, and Ruby share, so
  they can run as the same peer. Files are written atomically and
  owner-only, first use is locked so concurrent processes load one identity,
  a half-written pair is refused, and a private key others can read is
  refused unless you allow it.

### `agentspaces-derive`

- `#[derive(Entry)]` with `#[entry(schema = "shop.Order#v1")]` binds a type
  to its wire schema. A missing, repeated, or malformed attribute is a
  compile error that says what to write.

### `aspace`

One binary for scripts, hooks, and shells.

- **Commands**: `id`, `status`, `write`, `read`, `take`, `complete`,
  `watch`, `cards`, `call`, `work`, `seed`, `invite`, `daemon`, `mcp`,
  `doctor`, `completions`, and `man`. Every `--help` carries examples.
- **`aspace seed`** listens and serves a group until SIGINT, SIGTERM, or
  SIGHUP (it stops accepting, gives its links 2 s to send what they queued,
  and closes with exit 0). It serves a group it founds (`--found NAME`, the
  signed founding kept beside the keystore and reused, `--membership open`
  or `invite`), one founded from a text (`--group`), another seed's
  (`--join` with `--seeds`, the seed's own address skipped among them and
  the others redialed for as long as it runs), or the fleet file's. Flags:
  `--listen` (repeatable), `--advertise`, `--replicate` (repeatable),
  `--max-spaces`, and `--require-attestation`. It prints one JSON line,
  `{"event": "listening", "peer", "group", "join", "listen", "advertise",
  "membership"}`, and says on standard error whom it admits.
- **`aspace invite --found NAME`** prints an invite key (`aspace-inv1-...`)
  of an invite group the keystore founded, a delegation the founder signs
  (`--label`, `--not-after`, 7 days by default). Every command takes it with
  `--invite` or `ASPACE_INVITE`; a visitor that joins an invite group by id
  without one is refused (exit 4), naming the flag.
- **The contract**: results are JSON on standard output (`status`,
  `cards`, and `doctor` print text unless given `--json`), diagnostics go to
  standard error, and the exit codes are 0 success, 1 error, 2 refused or
  not found, 3 timeout, and 4 authentication or authorization.
- **`aspace work -- <program>`** runs the program once per task as an agent
  with a card. There is no shell: the entry arrives on standard input, the
  environment holds only `PATH`, `HOME`, `LANG`, three `ASPACE_*` task
  variables, and what `--env` names, and the program runs in its own process
  group under a deadline. The take is renewed while it runs. Exit 0 with a
  JSON object completes the task; anything else lets it lapse.
- **`aspace daemon`** stays joined and serves the other commands over an
  owner-only Unix socket, checking the connecting user's ID, with the same
  output and exit codes in milliseconds. Commands use it when it is running.
- **`aspace mcp`** serves the fleet's offerings as MCP tools (see
  `agentspaces-mcp`).
- **`aspace doctor`** checks the configuration (secrets redacted), the
  keystore's modes, the daemon socket, the gateway's token and policy files,
  each seed and its TLS attestation, the join, the clock, and a golden
  encoding self-check.

### `agentspaces-mcp`

The fleet catalogue as Model Context Protocol tools, on the official Rust SDK
(`rmcp`).

- **Transports**: stdio, and Streamable HTTP (loopback by default) that
  refuses to start without a token verifier (or an explicit
  `--allow-unauthenticated`, for use behind an authenticating proxy):
  static tokens, compared in constant time, or JWTs checked against an
  issuer, an audience, and a key set.
- **Access**: a policy maps token scopes to offerings (401 without a valid
  token, 403 out of scope), `--only` narrows what is offered, and browser
  Origin and Host headers are checked.
- **Tools**: one per offering, refreshed every 5 s with
  `notifications/tools/list_changed`, with progress notifications and
  cancellation. Card text is stripped of control and invisible characters,
  capped, and framed as data.
- **Schemas**: a Rust host can register entry types (`SchemaRegistry`, with
  the default `schemars` feature), so arguments and results are checked
  against their JSON Schemas.

### Example, documentation, and project

- **Example 32** (`examples/rust-fleet`): a Rust worker and a shell-script
  worker under `aspace work` serve example 02's Java research fleet, and
  `aspace call` invokes them through the catalogue.
- **Two peers in bash** (`examples/two-peers`): `aspace seed --found demo`,
  a writer, an `aspace work -- ./handler.sh` worker, a caller, and a late
  visitor that reads what the writer wrote after it left, with nothing but
  `aspace`. Its `verify.sh` checks the transcript, and
  `cargo test -p aspace --test two_peers` runs it on a plain runner.
- **The quick start without Java**: `quickstart/seed.sh` starts `aspace
  seed` (the Java seed stays one `SEED=java` away), and
  `quickstart/verify.sh` needs Rust alone.
- **Documentation**: the seed guide (`docs/seed.md`), the gateway guide
  (`docs/mcp.md`), and recipes for Codex, goose, Zed, Claude Code, GitHub
  Actions, and cron (`docs/recipes`).
- **Project**: the Apache 2.0 licence, contribution and security policies,
  CI on Linux and macOS, `cargo-deny`, and an OSV scan.

### Not in this release

- The parts of persistent data trees and the content swarm listed as not
  built above, and so fetching a spilled card's parts document.
- The hashed digest exchange and the lazy-push gossip tree, with its waits
  (SPEC §9.4); a listening peer answers full digests and pushes rumors to
  every link.
- Session attestation on the peer: the handshake exists in
  `agentspaces-wire`, but the peer uses `tcp` with signed frames or attested
  `tls`.
- A full mesh: a listening peer does not dial the members it learns of, so
  members reach one another through their hub; the `ws`, `http`, QUIC,
  DTLS, and WebRTC transports.
- The vote, aggregate, semantic discovery, and connector capabilities.
- Bindings for C, Swift, Kotlin, and WebAssembly, and framework adapters.
- `aspace` on Windows: the daemon's named pipe compiles but has not run, and
  `work` and the signal handling are Unix-only.
