# Changelog

All notable changes to AgentSpaces for Rust. The crates share one version,
which follows the AgentSpaces core.

## Unreleased: 0.8.0

- **An act's own time (SPEC §7.5a, draft).** A role grant that was live when an act happened now counts for that act (`warrants::counts_for`, `WarrantsIndex::judge_act`), so a replica still merges a party's earlier entries and takes when it hears them after the party's grant ended. A revocation counts for no act, and the wire is unchanged.
- **A displaced holder's completion is judged by the warrants (SPEC §7.4).** In a warranted group, a replica accepts a completion from a holder its better claim displaced only when that holder may take the entry at its claim's own stamp. A legacy group and the wire are unchanged.
- **PDT refs at parity with Java, Python, TypeScript and Ruby.** In `agentspaces-pdt`, a writer now cancels its own versions that another writer superseded, a read answers the last loaded version while newer heads load, and every head is recorded as it arrives so a merge never takes a head whole. A merge also stops fetching chain nodes after the first failed batch, and `Pdt::tick` passes over a ref a read holds instead of waiting for it.
- **Fix: a parent version goes before its child (SPEC annex H).** A writer now withdraws a superseded head only once no older version it supersedes is still live, so a parent no longer comes back as a head on every member.
- **Read secrecy for `closed` spaces (SPEC §7.5a, §5.3).** In a warranted group, a peer now serves a `closed` space, on every path it has, only to peers that hold read on it, and a writer without read works as a drop box that gets only acknowledgements. The `PeerCounters::secrecy` counters report what the peer withheld, and every other space is served as before.
- **A smaller, faster test build.** Each crate's integration tests now build as one test binary, `tests/integration.rs` (run one file with `cargo test -p <crate> --test integration <file>::`), and debug builds keep line tables only. A clean test build now writes about 3 GB of `target/` in about 40 s, compared with 7.3 GB and 65 s before.
- **One feature set for shared dependencies.** `serde`, `serde_json`, `tokio` and `tracing-subscriber` now come from `[workspace.dependencies]` with one feature list each, so every crate builds them alike.
- **The fleet model service and session log.** `ModelClient` calls and streams a model another peer serves, `ModelServer` serves named models with the host's functions, and `agentspaces::sessions::Sessions` keeps a shared session log, all on the same records as the Java model service, byte for byte. The `model-wire-peer` example is the interop peer for the cross-language test.
- **`aspace seed --http` reads the whole request head (fix).** The beacon server now reads a request up to its blank line, so a client whose request arrives in pieces gets the beacon document where it used to get a 404.
- **Interop audit tests no longer flake.** The audit interop test now accepts a fingerprint mismatch when a later round asked again, as SPEC annex I.6 allows, and a new spoiler test keeps the set moving during the descent.
- **Workers carry the reply tag (SPEC §10.6).** A take's answer carries its input's `aspace.reply` tag, on the completion and on every entry of a fork, unless the handler's `Reply` set it.
- **Reply and caller-peer tags on remote calls (SPEC §10.6).** `RemoteActions::invoke` writes every input with `aspace.reply` and `aspace.caller-peer` tags (`REPLY_TAG`, `CALLER_PEER_TAG`), so a result answers only the call whose tag it carries. The Java fleet agent and the Python, TypeScript and Ruby helpers do the same.
- **Example `desk-peer`.** The Rust peer of the Spring AI Agent polyglot desk serves the desk graph's `coach` branch and calls the desk.
- **Join requests.** `aspace join-request <workspace-url> --group <id>` asks a personal workspace to admit this keystore's peer to an invite group, waits for the owner's approval, and keeps the credential; `agentspaces_bootstrap::join_request` does the same for any Rust client.
- **Kept credentials.** `keystore::save_credential` and `load_credential` keep a join credential under `<keystore>/credentials/<group id>`, and `Config::peer_config` presents it when the peer joins that group with no invite key.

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

- **CBOR as Jackson writes it.** The encoder writes maps, arrays, texts,
  floats, big integers and decimals exactly as Jackson writes the equivalent
  Java values, including Jackson's chunking of long texts.
- **One encoding per value.** The decoder reads a network document only in
  that encoding, within the 64-level and 8 MiB bounds, and refuses everything
  else without a panic.
- **Golden vectors.** The peer passes the specification's golden vectors for
  every feature this release has, and refuses each hostile input among them
  for its own rule.
- **The wire encoding vectors.** Every vector of SPEC annex I (frames, space
  deltas, refs, signed peer advertisements, documents, and beacon documents)
  gets the verdict the vector names.
- **Real Jackson.** Long-text vectors recorded from Jackson
  (`interop/jackson-vectors`) are checked in both directions.

The cross-language suites prove the rest against running programs:

- **The Java reference node.** Membership, writes, takes, completions, take
  races, watches, AgentCards and remote actions all cross both ways between a
  Rust peer and a Java seed, over `tcp` and attested `tls`.
- **Example 02's Java research fleet** (example 32), over `tcp` and `tls`.
- **The Python, TypeScript, and Ruby clients around a Rust seed.** The three
  clients and a Rust peer join an `aspace seed` over `tcp` and attested `tls`,
  race to take the same tasks (each completed exactly once), and read and
  watch one another's writes.
- **Independent MCP clients:** the official TypeScript SDK and the Ruby
  `mcp` gem, over stdio and Streamable HTTP.

### SPEC v0.1.29 to v0.1.33

What a dial-only member of layers 0 to 3 must do, brought up to SPEC v0.1.33:

- **The wire encoding (SPEC §9.1, §9.2).** Every carrier read from the
  network decodes under its record schema of annex I and is dropped and
  counted unless re-encoding it gives back exactly the bytes received.
- **The clock (SPEC §7.3, §7.4, §9, §11a.4).** A stamp has one canonical text,
  a counter above 65,536 is refused at every merge point, and the clock never
  repeats a stamp; far-future states wait as deferred, and the seven stamp
  counters use Java's names.
- **The AppCard revision (SPEC §6.1a, §6.1b, §6.3).** The peer reads AppCard
  `kind`, `host.signOn`, `origin`, `formats` and spilled stubs, advertises
  `wire.appcard=2`, and bounds its advertisement cache at 8,192
  advertisements and 32 MiB.
- **The beacon document (SPEC §9.1).** A signed document must arrive as
  exactly its canonical JSON, with its signature and key in padded standard
  base64, and every member must hold Java's type.
- **Agent ids (SPEC §9.2 R5).** A local name holds no `:`.
- **Java interop** runs against the AgentSpaces 0.6.0 core.

### Content swarm, persistent data trees, and `spacewalk` (2026-11-19 to 2026-11-21)

A Rust member now shares files with a Java member
or the Groovy console both ways.

- **Values and the level-1 wire in `agentspaces-wire`.** `agentspaces-wire::pdt`
  holds the persistent data tree values (CIDs, nodes, maps, sets, vectors,
  blobs and refs), and `agentspaces-wire::content` holds the level-1 content
  messages, both matching the golden vectors byte for byte.
- **The tree exchange in the peer (`agentspaces::content`).** `Content` runs
  over a started `Peer`, serves and fetches trees from several sources, and
  verifies every node by its CID.
- **The piece exchange.** `publish_file` and `fetch_artifact` share files in
  pieces over resumable stores, and the `aspace` command gains `put`, `get`
  and `content ls`.
- **Refs (new crate `agentspaces-pdt`).** `Pdt` gives `map_ref`, `set_ref`
  and `tree_ref`, which read and merge the live heads of a name and swap with
  an inline delta of up to 32 KiB.
- **The file share.** `agentspaces-pdt::files::FileShare` publishes, lists,
  downloads and withdraws files the way the Groovy console's Add to space
  does, and a download checks the path and size and is never executable.
- **`spacewalk` (new crate).** A two-pane terminal UI and the commands
  `spacewalk ls`, `put`, `get` and `rm` share files in a space, joining by
  beacon and keeping a durable store.
- **Interop tests** under `ASPACE_INTEROP_REQUIRED=1`: trees, refs, the file
  share and artifacts, each both ways against a Java node.
- **Scope.** This release covers the `merge` swap; the `linear` swap,
  retention and node collection, large `payloadRef` content and the AppCard
  spill fetch come later.

### SPEC v0.1.36: timing and loops

No frame, field, hint, or vector changed; these are the behaviours SPEC
v0.1.36 restates in time and the reference node's loop changes a peer can
observe.

- **The settle guarantee's pairing (§7.4).** A peer remembers the claims it
  displaced and pairs them with their completions, and a displaced holder that
  completed offers its claim again, at most six times
  (`PeerCounters::displaced_reoffers`).
- **Due work, not fixed ticks.** Housekeeping, the watch sweep, idle rounds,
  the content swarm and the persistent values' ticker now run when their work
  falls due and sleep while idle.
- **Time.** Local periods, push subscription leases included, run on the
  monotonic clock, so a laptop sleep or a clock step lapses nothing, and a
  peer back from a suspend introduces itself again at once.
- **Loop health.** `Peer::loop_health()` reads the loop's heartbeat, which a
  watchdog thread checks every 2 s for slow and wedged turns, missed
  deadlines and clock steps.
- **The TTL floor.** A configured TTL or lease under 60 s warns, and is
  refused under `AGENTSPACES_TTL_STRICT=true` unless
  `AGENTSPACES_TTL_OVERRIDES` names it.
- **A silent seed is left.** After 45 s of silence on the dialed link the peer
  pings its seed, and if the link stays silent for 2 s more it redials,
  another seed first.
- **A dial-only peer answers its seed's `DIGEST`.** Its own rumors lost on its
  only link are repaired when the seed's anti-entropy round reaches it, and
  only the seed's own `DIGEST` is answered.
- **One redial table.** After a failed round of dials, the peer waits 5 s,
  10 s, 20 s and 30 s with jitter before the next, and a wake from a suspend
  starts the table over, the same rules every client keeps.
- **Seeds dialed concurrently.** A join and each redial round dial their seeds
  250 ms apart (RFC 8305), and the first to answer wins, so a dead first seed
  costs a quarter second.
- **A listening peer rounds with dial-only links.** Its anti-entropy partner
  is drawn from every member it holds a link to, so a dial-only member's lost
  rumors reach a Rust seed too.
- **Targeted rounds toward displaced holders.** While this peer's claim holds
  an entry, it sends each holder that claim displaced a round of its own, so
  the winner learns a displaced holder's completion within one round
  (`PeerCounters::displaced_pull_rounds`).
- **A peer never gives up redialing.** A whole window without a link raises
  `PeerEvent::Unreachable` once and the redial goes on until the peer closes,
  so the `aspace` residents run through an outage; `PeerEvent::GaveUp` is no
  longer sent.
- **One set of redial counters.** `PeerCounters` gains `wake_pings`,
  `seed_dials` and `late_seed_channels`, the names every client keeps.
- **A take context renews only while its agent is bound.** Once the agent is
  revoked or stopped, `TakeContext::renew` refuses, so a spawned task cannot
  keep the entry after its agent is gone.
- **A wake re-checks held takes.** On a wall-clock step the peer renews a
  hold still running and stops renewing one that lapsed while the host slept,
  counting its late result in `Bound::late_takes`.
- **When a take has lapsed.** A take lapses once its claim is displaced, the
  entry is completed or withdrawn, or its lease passes (`TakeContext::lapsed`),
  and a result after that completes nothing.
- **A dial-only displaced holder answers the winner's round.** A dial-only
  peer answers a relayed `DIGEST` only for entries where a better claim
  displaced its own, under a per-asker pace, so the winner learns that
  holder's completion.
- **A frozen process is a wake.** A loop wake more than 30 s late counts as a
  wake, so the peer pings its seed, re-checks held takes and probes silent
  members before judging them, and a freeze drops nobody.
- **The dead-link rule on every dialed seed link.** A listening peer that
  also dialed a seed watches that link by the same 45 s and 2 s rule as a
  dial-only peer.
- **A dial-only idle member for the mixed idle run.**
  `cargo run --example idle_member -- HOST PORT FOUNDING` joins through one
  seed, stays idle, and answers `view`, `counters` and `quit` on standard
  input.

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
  space, the advertisements, the revocations, and the membership view.
- Private keys are wiped on drop and print as `<redacted>`.

### `agentspaces`

The fleet member on Tokio.

- **`Peer`**: joins a group through a seed over `tcp`, or over `tls` 1.3 with
  channel certificates, folds replicated state, verifies every signature,
  refuses revoked members, and redials a lost seed, with bounded caches and
  queues.
- **Payloads over 64 KiB** travel as content-addressed blocks, fetched from
  the writer or another member that holds them.
- **The Space API** (`Fleet`, `Space`): leased `write`, `renew_write`, and
  `cancel`; `read`, `read_all`, and `get`; an exclusive `take` with `complete`
  and `renew`; `watch`; and `notify`.
- **Typed entries**: `#[derive(Entry)]` types are written as Jackson writes
  the equivalent Java record and read back with `read_typed`, `take_typed`,
  `watch_typed`, and `notify_typed`.
- **A JSON bridge** for payloads, with tagged forms (`$int`, `$decimal`)
  where CBOR holds more than JSON.
- **A blocking facade** (`agentspaces::blocking`) for code without an async
  runtime.
- **Workers**: `fleet.agent(name)` binds `take` and `notify` handlers under
  the agent's own identity and publishes its AgentCard, and `ctx.keepalive`
  renews a take while a long call runs.
- **Remote actions and `FleetCatalog`**: the actions on live, verified,
  unrevoked cards, invoked by writing the input and awaiting the correlated
  result, with replicas folded into one offering under a stable name.
- **Configuration**: the `ASPACE_*` variables over the shared fleet YAML
  (`~/.config/agentspaces/fleet.yaml`) that the Java, Ruby, and Node hosts
  read; a plaintext seed off loopback needs the `dev-local` profile.
- **A listening configuration** (`Overrides::listening`): listeners come from
  `--listen`, `ASPACE_LISTEN`, or the fleet file's `agentspaces.bind`, as the
  Java starter spells it, and a dial-only configuration never reads them.
- **Invite keys in the configuration** (`--invite`, `ASPACE_INVITE`):
  `Config::peer_config` signs the peer's PeerID under the key's delegation
  and presents it when joining (SPEC §5.1), and no refusal shows the key's
  secret.
- **Listening** (`PeerConfig::listen_on`, `Fleet::listen`): a peer started
  with `tcp` or `tls` listeners serves its members as a hub, admits newcomers
  under the group's policy, forwards rumors, answers anti-entropy, relays
  frames and serves payload blocks, with every bound counted in
  `PeerCounters::listen`.
- **Founding**: `group::found` and `group::found_or_load` found a group with
  a signed founding document and keep it beside the keystore, so a listening
  founder restarts with the same GroupID.
- **Draining** (`Peer::drain`): a listening peer stops accepting links and
  waits, bounded, until its links have handed what they queued to their
  transports, before it closes.
- **The membership view on a new link**: a member back on a new link hears
  the live members' advertisements again, as a newcomer does.
- **A byte bound per space** (`PeerConfig::space_max_bytes`, 256 MiB by
  default) beside the entry bound.
- **The keystore**: the directory layout Java, Python, and Ruby share, so
  they can run as the same peer, with atomic owner-only files and a locked
  first use.

### `agentspaces-derive`

- `#[derive(Entry)]` with `#[entry(schema = "shop.Order#v1")]` binds a type
  to its wire schema, and a malformed attribute is a compile error that says
  what to write.

### `aspace`

One binary for scripts, hooks, and shells.

- **Commands**: `id`, `status`, `write`, `read`, `take`, `complete`,
  `watch`, `cards`, `call`, `work`, `seed`, `invite`, `daemon`, `mcp`,
  `doctor`, `completions`, and `man`. Every `--help` carries examples.
- **`aspace seed`** listens and serves a group until a signal, founding one
  (`--found NAME`), joining another seed's, or reading the fleet file's, and
  prints one JSON `listening` line.
- **`aspace invite --found NAME`** prints an invite key (`aspace-inv1-...`)
  for an invite group the keystore founded, which every command takes with
  `--invite` or `ASPACE_INVITE`.
- **The contract**: results are JSON on standard output, diagnostics go to
  standard error, and the exit codes are 0 success, 1 error, 2 refused or not
  found, 3 timeout, and 4 authentication or authorization.
- **`aspace work -- <program>`** runs the program once per task as an agent
  with a card, with no shell and a minimal environment; exit 0 with a JSON
  object completes the task.
- **`aspace daemon`** stays joined and serves the other commands over an
  owner-only Unix socket, which the commands use when it is running.
- **`aspace mcp`** serves the fleet's offerings as MCP tools (see
  `agentspaces-mcp`).
- **`aspace doctor`** checks the configuration, the keystore, the daemon,
  the gateway's files, each seed and its TLS attestation, the join, the
  clock, and the encoding.

### `agentspaces-mcp`

The fleet catalogue as Model Context Protocol tools, on the official Rust SDK
(`rmcp`).

- **Transports**: stdio, and Streamable HTTP, which needs static tokens or
  JWTs checked against an issuer, an audience and a key set, unless started
  with `--allow-unauthenticated` behind a proxy.
- **Access**: a policy maps token scopes to offerings, `--only` narrows what
  is offered, and browser Origin and Host headers are checked.
- **Tools**: one per offering, refreshed every 5 s with progress and
  cancellation, and card text is cleaned, capped and framed as data.
- **Schemas**: a Rust host can register entry types (`SchemaRegistry`), so
  arguments and results are checked against their JSON Schemas.

### Example, documentation, and project

- **Example 32** (`examples/rust-fleet`): a Rust worker and a shell-script
  worker under `aspace work` serve example 02's Java research fleet, and
  `aspace call` invokes them through the catalogue.
- **Two peers in bash** (`examples/two-peers`): a seed, a writer, a worker, a
  caller and a late visitor run with nothing but `aspace`, and
  `cargo test -p aspace --test two_peers` runs it on a plain runner.
- **The quick start without Java**: `quickstart/seed.sh` starts `aspace
  seed` (the Java seed stays one `SEED=java` away), and
  `quickstart/verify.sh` needs Rust alone.
- **Documentation**: the seed guide (`docs/seed.md`), the gateway guide
  (`docs/mcp.md`), and recipes for Codex, goose, Zed, Claude Code, GitHub
  Actions, and cron (`docs/recipes`).
- **Project**: the Apache 2.0 licence, contribution and security policies,
  CI on Linux and macOS, `cargo-deny`, and an OSV scan.

### Scope of this release

- Persistent data trees and the content swarm cover the parts listed above,
  with spilled-card fetches to follow.
- A listening peer answers full digests and pushes rumors to every link; the
  hashed digest exchange and the lazy-push gossip tree (SPEC §9.4) come later.
- The peer uses `tcp` with signed frames or attested `tls`, and the
  session-attestation handshake lives in `agentspaces-wire`.
- Members reach one another through their hub over `tcp` and `tls`; a full
  mesh and the `ws`, `http`, QUIC, DTLS, and WebRTC transports come later.
- The vote, aggregate, semantic discovery, and connector capabilities come
  in a later release.
- Bindings for C, Swift, Kotlin, and WebAssembly, and framework adapters, come
  in a later release.
- `aspace` runs on Linux and macOS; its Windows named pipe compiles, and
  `work` and the signal handling are Unix-only.
