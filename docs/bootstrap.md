# Finding a group: the bootstrap chain

A peer needs somewhere to dial first. Its configured seeds are one answer; the bootstrap chain adds
the others the Java peers use (SPEC §10.0a), with the same names, settings, and behavior: a beacon
document at a URL or in a file, DNS (a TXT record, SRV records, DNS-SD), the SRV records Kubernetes
publishes, and multicast on the local segment. A locator only suggests addresses: the peer dials
them as it dials any stranger, so a wrong answer can delay a join and cannot place a stranger in the
group.

- [A beacon URL](#a-beacon-url)
- [The bootstrap block](#the-bootstrap-block)
- [What the chain does with the answers](#what-the-chain-does-with-the-answers)
- [Serving a beacon document from aspace seed](#serving-a-beacon-document-from-aspace-seed)
- [Multicast](#multicast)
- [In a Rust program](#in-a-rust-program)

## A beacon URL

The shortest way in: the group's id and a beacon's URL, and no seed list.

```sh
aspace --profile dev-local --join aspace://z3Lmhu2Y... \
  --beacon http://127.0.0.1:7670/.well-known/agentspaces/beacon.json status
```

`--beacon` (or `ASPACE_BEACON`) adds the URL to the chain after any seeds. The peer fetches the
signed document, checks the signature, takes the group's signed founding from it (so it needs no
founding from a seed), and dials the seeds it lists. A URL given here may be plain `http://` and a
private address; one in the fleet file must say so (`url-allow-plain`, `url-allow-private`).

`spacewalk --beacon URL` does the same and also learns the group from the document, so it needs no
`--join`.

## The bootstrap block

The fleet file takes a `bootstrap:` block under `agentspaces:` (every group's) and under a group
(its own keys win), with the Java starter's keys:

```yaml
agentspaces:
  bootstrap:
    order: [ seeds, dns-sd, dns-txt, url ]      # default: seeds, dns-sd, dns-txt, dns-srv, k8s, url, document, multicast
    domain: auto                                 # or a list; auto reads AGENTSPACES_DOMAIN and resolv.conf
    timeout: 3s
    refresh-min: 30s                             # the re-ask floor and ceiling
    refresh-max: 10m
  groups:
    - name: research
      join: aspace://z3Lmhu2Y...
      bootstrap:
        url: https://beacon.corp.example/.well-known/agentspaces/beacon.json
        beacon-peer: zHq...                      # the PeerID that must have signed
```

| Key | Default | Meaning |
|---|---|---|
| `order` | the eight locators above | which locators the chain asks, in order |
| `first-wins` | `false` | ask one at a time and stop at the first that names endpoints |
| `timeout` | `3s` | per locator |
| `refresh-min`, `refresh-max` | `30s`, `10m` | when a peer that lost every seed asks again: an answer's TTL, clamped between them |
| `require` | `false` | the first locate must answer something, or the start fails naming each locator's trace |
| `trace` | `false` | log every locate at INFO |
| `url`, `url-allow-plain`, `url-allow-private`, `url-allow-hosts`, `url-allow-unsigned`, `beacon-peer` | none, `false`, `false`, any, `false`, none | the beacon URLs and their guards: HTTPS, public addresses, signed documents, at most 64 KiB, 3 s, at most two redirects on the same host |
| `document` | none | a beacon document file |
| `domain` | `auto` | where `dns-txt` (`agentspaces.<domain>` TXT `url=`) and `dns-sd` (`_agentspaces._tcp.<domain>`) look |
| `dns-srv`, `dns-srv-scheme` | none | SRV records at this owner name |
| `dns-sd-any-group` | `false` | take a DNS-SD instance of another group |
| `k8s` | none | `service`, `namespace`, `port-name`, `cluster-domain`, `protocol`: the headless service's SRV records |
| `accept-group-id-from` | `url`, `document` | the locators whose group id claim a request without one takes; DNS ones need `insecure-group-id` |
| `expand-names` | `true` | one endpoint per address of a host name |

## What the chain does with the answers

The chain asks its locators at once (each within `timeout`) and merges what they say: endpoints in
locator order, each locator's by priority, duplicates dropped; the first founding; the shortest
TTL. The peer dials the merged endpoints ahead of its seeds. A join by id that gets the group's
signed founding from the chain joins with it once it verifies against the id. A dial-only peer that
the chain gives nothing to dial asks again within its join timeout, after 1 s, then 2 s, up to 5 s
between asks. Once joined, a peer that loses every link asks again when a redial round reaches no
seed, no more often than `refresh-min`, and takes the new endpoints.

## Serving a beacon document from aspace seed

```sh
aspace --profile dev-local seed --found demo --listen tcp://127.0.0.1:0 --http 127.0.0.1:7780
```

`--http` serves the group's beacon document at `http://ADDR/.well-known/agentspaces/beacon.json`,
signed with the seed's key, with the group's signed founding (when the seed founded it) and the
seed's listeners. A Java peer's `url` locator, the personal workspace (PWS), and `--beacon` read it.

## Multicast

`agentspaces_bootstrap::MulticastBeacon` sends a peer's signed self-advertisement to
`239.255.42.99:7787` (the Java default), 1, 2, 10, then 20 intervals apart, and keeps the endpoints
of the group's members it hears; its `locator()` answers the chain's `multicast` slot. A joiner
starts one with `MulticastBeacon::listen` before it joins. The datagram is the one the Java
`MulticastBeacon` sends unsealed; sealed datagrams are not read yet. Some hosts refuse multicast on
their default interface (macOS asks for the Local Network permission first); `start_on` and
`listen_on` take the interfaces to use.

## In a Rust program

```rust
use agentspaces::config::{Config, Overrides};
use agentspaces::peer::Peer;

let config = Config::from_env(&Overrides::default())?;
let mut peer_config = config.peer_config(config.identity()?)?;
peer_config.bootstrap = agentspaces_bootstrap::bootstrap_for(&config)?;
let peer = Peer::start(peer_config).await?;
```

`agentspaces::bootstrap` holds the chain, the seeds locator, and the policy; the
`agentspaces-bootstrap` crate holds the network locators and `assemble`, which builds a chain from a
`BootstrapSettings`.
