# CSLv2 — Hybrid Post-Quantum Key Exchange for TLS 1.3 in Rust

CSLv2 is a TLS 1.3 client written in Rust that demonstrates **client-side key-exchange policy
control** for the transition to post-quantum cryptography. It uses [Rustls](https://github.com/rustls/rustls)
backed by [AWS-LC](https://github.com/aws/aws-lc) and can negotiate the hybrid group
`X25519MLKEM768` (X25519 + ML-KEM-768) alongside classical elliptic-curve groups.

The central idea is a **monotonic host-state ratchet**: the client remembers, per hostname,
whether it has ever seen a server negotiate a hybrid group, and uses that memory to decide
between a compatible classical baseline connection, a background hybrid-only *capability probe*,
and a subsequent mandatory hybrid-only connection. Once a host has been observed supporting
hybrid key exchange, the state can only move forward — it is never downgraded by a later
classical observation.

Everything documented here reflects the current source code. Functionality that is planned but
not implemented is explicitly marked as such.

## Table of Contents

- [Background and Motivation](#background-and-motivation)
- [Architecture](#architecture)
  - [High-Level Architecture](#high-level-architecture)
  - [Module Responsibilities](#module-responsibilities)
  - [Cryptographic Provider and Group Configuration](#cryptographic-provider-and-group-configuration)
  - [Identifying the Negotiated Group](#identifying-the-negotiated-group)
  - [The Host-State Store](#the-host-state-store)
  - [Background Probe and Thread Coordination](#background-probe-and-thread-coordination)
  - [Design Decisions and Tradeoffs](#design-decisions-and-tradeoffs)
- [Key-Exchange Policies](#key-exchange-policies)
- [Monotonic Host-State Ratchet](#monotonic-host-state-ratchet)
- [Connection Lifecycle and Hybrid Probing](#connection-lifecycle-and-hybrid-probing)
- [Technology Stack](#technology-stack)
- [Installation and Setup](#installation-and-setup)
- [Local OpenSSL Test Environment](#local-openssl-test-environment)
- [Experimental Results and Validation](#experimental-results-and-validation)
- [Security Considerations and Limitations](#security-considerations-and-limitations)
- [Current Limitations and Future Work](#current-limitations-and-future-work)
- [Project Structure](#project-structure)
- [Tests](#tests)
- [References](#references)

## Background and Motivation

### The harvest-now-decrypt-later threat

A long-lived encrypted session captured today can be decrypted retroactively if the attacker
later obtains the session keys. With classical key exchange (e.g. X25519), an adversary with
sufficiently large quantum computers could compute ephemeral ECDH secrets from recorded
handshakes. This "harvest now, decrypt later" (HNDL) model means traffic with confidentiality
requirements spanning years — state secrets, medical records, intellectual property — is
already at risk from capture today, even though large quantum computers do not yet exist.

### Hybrid key exchange during the transition

Post-quantum key-exchange algorithms such as ML-KEM-768 (FIPS 203) do not have the decades of
deployment scrutiny that elliptic-curve Diffie–Hellman has. The pragmatic mitigation used by
the IETF and major TLS deployments is **hybrid key exchange**: two independent key exchanges
run in one handshake — classical X25519 *and* post-quantum ML-KEM-768 — and their shared
secrets are concatenated before key derivation. The session keys remain secure as long as
*at least one* of the two algorithms holds. In TLS, this combination is the `X25519MLKEM768`
named group (IANA code point `0x11EC`), which Rustls implements in its AWS-LC provider.

### Why TLS 1.3

TLS 1.3 (RFC 8446) is the first TLS version designed around a single, extensible key-exchange
framework: cipher-suite key exchange is removed, groups are negotiated through the
`supported_groups` and `key_share` extensions, and a HelloRetryRequest lets a server redirect
the client to a group for which no key share was initially sent. This makes adding a hybrid
group a clean, standardised change rather than a protocol redesign. CSLv2 configures Rustls
for TLS 1.3 **only** — no TLS 1.2 or earlier is ever negotiated.

### Why Rustls and AWS-LC

- **Rustls** is a modern TLS library written in Rust, with memory-safe handling of protocol
  state and pluggable cryptography providers. Its provider API exposes exactly the hooks this
  project needs: selecting the cryptography provider, overriding the offered key-exchange
  groups, and inspecting the negotiated group after the handshake.
- **AWS-LC** is AWS's OpenSSL-derived cryptography library. Through the `aws-lc-rs` bindings it
  supplies Rustls' default provider, including the `X25519`, `X25519MLKEM768`, `SECP384R1`, and
  `SECP256R1` key-exchange groups used here.

### Why client-side policies and a host-state ratchet

A client cannot assume hybrid support on first contact: a large share of TLS servers today
still negotiate classical-only key exchange, and a hybrid-mandatory client would simply fail
against them. Conversely, a purely opportunistic client that offers hybrid first may still end
up classical whenever the server prefers classical — even on servers that *do* support hybrid.

CSLv2 addresses this with two mechanisms:

1. **Explicit key-exchange policies** (`KXPOLICY`) that constrain which groups the client
   offers — from mandatory hybrid (`PqOnly`) to classical-only (`NoPQ`).
2. **A per-host state ratchet** (`HostStateStore`) that remembers observed server capability
   and lets the client *upgrade its own behaviour over time*: start compatible, probe for
   hybrid capability in the background, then enforce hybrid on later connections once
   capability has been proven.

The objective is not to claim an unconditionally downgrade-proof client — see
[Security Considerations](#security-considerations-and-limitations) — but to explore, in
working code, how a client can migrate toward post-quantum key exchange without sacrificing
compatibility.

## Architecture

### High-Level Architecture

The application is a plain Rust binary. `src/main.rs` drives a small demonstration: two
successive connections to a test server under the `PqPreferred` policy, exercising the
baseline → probe → ratchet-upgrade flow. The TLS layer, transport layer, and identity layer
are separate modules.

```mermaid
flowchart TB
    MAIN["main() — src/main.rs<br/>owns Arc&lt;Mutex&gt; HostStateStore"]

    subgraph tlslayer["TLS layer — src/tls/"]
        CONNECT["client::connect() — policy dispatch"]
        BASELINE["client::baseline()"]
        PROBE["client::classical_with_hybrid_probe()"]
        PQONLY["client::pq_only()"]
        CLASSICAL["client::classical_only()"]
        HS["client::connect_and_handshake()"]
        CFG["client::client_config()"]
        POLICY["policy::client_policy()<br/>policy::negotiated_group()"]
        STORE["host_state::HostStateStore"]
    end

    subgraph transport["Transport layer — src/transport/"]
        TCP["tcp::make_connection()"]
    end

    subgraph identity["Identity layer — src/identity/"]
        ROOTS["trust_store::create_root_store()"]
    end

    subgraph rustlsbox["rustls 0.23 + AWS-LC"]
        CC["ClientConnection<br/>TLS 1.3 handshake state machine"]
        PROV["aws_lc_rs default provider<br/>kx_groups overridden by policy"]
    end

    MAIN -->|"connect(host, port, policy, store)"| CONNECT
    CONNECT -->|"state Unknown / None"| BASELINE
    CONNECT -->|"state ClassicalSeen"| PROBE
    CONNECT -->|"state HybridSeen"| PQONLY
    CONNECT -->|"policy NoPQ"| CLASSICAL
    PROBE --> BASELINE
    PROBE -->|"thread::spawn — background probe"| PQONLY
    BASELINE --> HS
    PQONLY --> HS
    CLASSICAL --> HS
    HS --> CFG
    HS --> TCP
    CFG --> POLICY
    CFG --> ROOTS
    CONNECT -->|"get_state()"| STORE
    BASELINE -->|"record_handshake_result()"| STORE
    PROBE -->|"record_hybrid()"| STORE
    HS --> CC
    TCP -->|"TcpStream passed to complete_io()"| CC
    CFG --> PROV
```

### Module Responsibilities

| Module | Key items | Responsibility |
|---|---|---|
| `src/main.rs` | `main()` | Application entry point. Creates the shared `Arc<Mutex<HostStateStore>>`, then performs two connections to `hybrid.test:8445` under `PqPreferred`, printing the observed host state before and after the probe. |
| `src/tls/client.rs` | `client_config()`, `connect_and_handshake()`, `baseline()`, `pq_only()`, `classical_only()`, `classical_with_hybrid_probe()`, `connect()` | Builds TLS client configurations, performs handshakes, implements the three connection strategies and the background probe, and exposes the single entry point `connect()`. |
| `src/tls/policy.rs` | `KXPOLICY`, `NegotiatedKX`, `client_policy()`, `negotiated_group()` | Maps a policy to an ordered list of supported key-exchange groups, and classifies the group negotiated in a completed handshake as `Hybrid`, `Classical`, or `Unknown`. |
| `src/tls/host_state.rs` | `HostState`, `HostRecord`, `HostStateStore` | In-memory, hostname-keyed store implementing the monotonic ratchet (`record_hybrid()`, `record_classical()`, `record_handshake_result()`, `get_state()`). |
| `src/identity/trust_store.rs` | `create_root_store()` | Builds the `RootCertStore`: the Mozilla `webpki-roots` set **plus** the local development CA, which is embedded into the binary at compile time via `include_bytes!`. |
| `src/transport/tcp.rs` | `make_connection()`, `read_frame()` | TCP dialling (`TcpStream::connect`) used by every TLS path, plus a length-prefixed frame reader. |
| `src/transport/framing.rs` | `create_frame()` | Builds `[u32 big-endian length][payload]` frames. |
| `src/transport/server.rs` | `start_server()` | A plaintext (non-TLS) single-connection TCP echo server on `127.0.0.1:8080`. |
| `src/application/chat.rs` | `message()` | A plaintext stdin chat loop over the framing layer. |

> **Note:** `transport/server.rs`, `transport/framing.rs`, `transport/tcp.rs::read_frame()`, and
> `application/chat.rs` are earlier plaintext TCP exercises. They compile as part of the crate
> but are **not invoked from `main()`**; the current program exercises only the TLS client path.
> They are kept as scaffolding for a future TLS-secured chat application.

### Cryptographic Provider and Group Configuration

`client_config()` builds a `rustls::ClientConfig`:

```rust
let mut provider = rustls::crypto::aws_lc_rs::default_provider();

// Configure supported KX groups according to policy.
provider.kx_groups = policy::client_policy(user_policy);

let config = ClientConfig::builder_with_provider(Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

Three things are pinned down here:

1. **Provider** — the AWS-LC provider supplies all cryptography: X25519, ML-KEM-768
   encapsulation inside the `X25519MLKEM768` group, P-256/P-384 ECDH, AEAD ciphers, and
   signature verification.
2. **Key-exchange groups** — the provider default list is *replaced* by the policy vector
   (see [Key-Exchange Policies](#key-exchange-policies)). Group order matters in one specific
   way: Rustls sends a TLS 1.3 `key_share` entry for the first group in the list (for a hybrid
   first entry it may also add the classical component share "for free"), and lists *all*
   configured groups in `supported_groups`. If the server selects a group for which no key
   share was sent, Rustls handles the resulting HelloRetryRequest transparently.
3. **Protocol versions** — `with_protocol_versions(&[&rustls::version::TLS13])` restricts the
   client to TLS 1.3 exclusively.

Certificates are validated against the root store from `create_root_store()`; there is no
client authentication (`with_no_client_auth()`).

### Identifying the Negotiated Group

After a baseline handshake, `policy::negotiated_group(&connection)` inspects the negotiated
group:

```rust
let key_exchage = connection
    .negotiated_key_exchange_group()
    .map(|g| format!("{:?}", g.name()));
match key_exchage.as_deref() {
    Some("X25519MLKEM768") => NegotiatedKX::Hybrid,
    Some("X25519") | Some("SECP384R1") | Some("SECP256R1") => NegotiatedKX::Classical,
    _ => NegotiatedKX::Unknown,
}
```

Rustls returns the group as a `&'static dyn SupportedKxGroup`; its `name()` returns a
`rustls::NamedGroup` enum value whose `Debug` string is matched here.

**Verified implementation detail:** the `Debug` names of `rustls::NamedGroup` variants are
`X25519`, `X25519MLKEM768`, but `secp256r1` and `secp384r1` (lowercase). The match arms
`"SECP384R1"` / `"SECP256R1"` therefore never match a P-256/P-384 negotiation; such a
handshake classifies as `NegotiatedKX::Unknown`, and `record_handshake_result()` treats
`Unknown` as a no-op — the host state is left unchanged. In practice X25519 is the classical
group negotiated in this project's tests, so this only affects hypothetical P-curve
negotiations, but it is documented here because it is a real property of the current code.

### The Host-State Store

`HostStateStore` is a `HashMap<String, HostRecord>` keyed **by hostname string only** (not
host:port, not IP address). Each `HostRecord` holds:

```rust
pub struct HostRecord {
    pub state: HostState,          // Unknown | HybridSeen | ClassicalSeen
    pub last_updated: SystemTime,
}
```

The store is created once in `main()` and shared as `Arc<Mutex<HostStateStore>>`. All access —
reads in `connect()`, writes in `baseline()` and in the probe thread — takes the mutex, and
every lock guard is scoped to the smallest possible block so the lock is never held across
network I/O. See [Monotonic Host-State Ratchet](#monotonic-host-state-ratchet) for the state
machine itself.

### Background Probe and Thread Coordination

`classical_with_hybrid_probe()` implements the upgrade path. Its return type carries both the
usable foreground connection and the probe's thread handle:

```rust
pub fn classical_with_hybrid_probe(
    host: &str,
    port: u16,
    store: Arc<Mutex<HostStateStore>>,
) -> Result<(ClientConnection, TcpStream, JoinHandle<()>), Box<dyn std::error::Error>>
```

Behaviour:

1. The **foreground baseline** connection is established first (`baseline()`), and the
   negotiated group is recorded in the store.
2. A background thread is spawned with `thread::spawn`. It re-reads the host state under the
   mutex and proceeds **only if the state is exactly `ClassicalSeen`**.
3. The probe thread runs `pq_only()` — a *separate* TLS connection configured hybrid-only. On
   success it calls `record_hybrid()`; on failure it logs the error and leaves the state
   untouched.
4. The `JoinHandle` is returned to the caller, which may `join()` it to wait for the probe and
   observe the final state (as `main.rs` does).

**A probe never upgrades an existing connection.** The foreground baseline connection remains
whatever the server negotiated for it (classical, in the observed experiments). The probe
result only affects *future* connections through the ratchet.

Connection lifetime is a deliberate part of the design. `main.rs` scopes the first connection
in a block so its `ClientConnection` and `TcpStream` are dropped before the second connection
is attempted, and keeps only the probe's `JoinHandle` from the second. This was the fix for a
real deadlock observed during development (see [Experiment F](#experiment-f-connection-lifecycle-debugging)).

### Design Decisions and Tradeoffs

| Decision | Rationale | Tradeoff |
|---|---|---|
| Baseline-first under `PqPreferred` | Guarantees the client can always talk to a classical-only server; capability is discovered rather than assumed. | First contact with a hybrid-capable server may still be classical (see below), so those bytes are not hybrid-protected. |
| X25519 listed **before** `X25519MLKEM768` in `PqPreferred` | The first group gets the client's key share, so the most-compatible classical group is offered with a live share. Effective group selection is driven by server preference among the offered groups. | A server that prefers classical will get classical even though it supports hybrid — which is exactly what the capability probe is designed to detect and work around. |
| Probe as a **separate connection** | A TLS 1.3 connection's keys are fixed at handshake time; a group cannot be renegotiated mid-connection. | Costs one extra handshake and socket; the probe duplicates work the baseline already did. |
| Background (threaded) probe | The foreground connection is usable immediately; the probe does not delay application data. | Requires mutex discipline and `JoinHandle` ownership; concurrency bugs are possible (one was found and fixed — Experiment F). |
| Monotonic ratchet (no downgrade) | A single classical observation could otherwise flip the state back and forth on servers with mixed backends, repeatedly triggering probes and never enforcing hybrid. | If a server *permanently* drops hybrid support, the client keeps attempting hybrid until manually reset (state is in-memory, so a restart resets it). |
| In-memory, hostname-keyed state | No filesystem or database dependency; trivially shareable across threads via `Arc<Mutex<…>>`. | State is lost on process restart; hosts that differ only by port share one record. |
| Blocking `complete_io()` handshake loop | Simple, dependency-free, and matches Rustls' low-level API. | No timeouts: a server that accepts TCP but stalls the handshake blocks the thread indefinitely (a variant of this was observed in Experiment F). |
| State writes only on the baseline and probe paths | Keeps `pq_only()`/`classical_only()` as pure, explicit policy connections. | A `PqOnly` or `NoPQ` connection does not update the ratchet even if it observes a group. |

## Key-Exchange Policies

`KXPOLICY` (in `src/tls/policy.rs`) selects the group vector passed to the Rustls provider.
The default policy is `PqPreferred`.

```rust
pub enum KXPOLICY {
    PqOnly,
    PqPreferred,
    NoPQ,
}
```

### PQ-only (`PqOnly`)

```rust
KXPOLICY::PqOnly => vec![X25519MLKEM768]
```

- The client offers **only** the hybrid group `X25519MLKEM768` and sends a key share for it.
- Hybrid key exchange is **mandatory**: if the server cannot negotiate `X25519MLKEM768`, the
  handshake fails. The failure is observed as a `handshake_failure` TLS alert from the server
  and surfaces as an error from `complete_io()` — verified against a classical-only OpenSSL
  endpoint (see [Experiment B](#experiment-b-classical-only-handshake) and the
  [OpenSSL test environment](#local-openssl-test-environment)).
- `connect()` with `PqOnly` returns `(connection, stream, None)` — no probe is ever started.

### PQ-preferred (`PqPreferred`)

```rust
KXPOLICY::PqPreferred => vec![X25519, X25519MLKEM768, SECP384R1, SECP256R1]
```

- This is the **baseline and upgrade** policy. It offers four groups, so it can negotiate with
  classical-only, hybrid-capable, and P-curve servers alike.
- **Baseline negotiation is compatibility-first.** The key share is sent for X25519 (first in
  the list); the server picks the final group by its own preference among the offered groups.
  On the development test server configured with both groups but preferring classical, the
  baseline reliably negotiated X25519 (Experiments C/D).
- **Negotiated-group inspection:** after each baseline handshake, `negotiated_group()` maps the
  negotiated group to `Hybrid` / `Classical` / `Unknown`, and `record_handshake_result()`
  updates the host state accordingly.
- **Ratchet influence on subsequent connections.** `connect()` consults the store *before*
  connecting:
  - `Unknown` (or no record) → plain baseline.
  - `ClassicalSeen` → baseline in the foreground **plus a background hybrid-only probe**
    (`classical_with_hybrid_probe()`).
  - `HybridSeen` → **hybrid-only connection directly** (`pq_only()`), no baseline, no probe.
- **Probe trigger:** the probe is started only when the stored state is exactly
  `ClassicalSeen` — i.e. the server has negotiated classical with this client before, and the
  client has no evidence yet that it can do hybrid.
- **Probe success** → `record_hybrid()` → state becomes `HybridSeen`; all future connections
  to that host take the hybrid-only path. **Probe failure** → the error is logged, the state
  remains `ClassicalSeen`, and future connections keep using baseline + probe.

### No-PQ (`NoPQ`)

```rust
KXPOLICY::NoPQ => vec![X25519, SECP384R1, SECP256R1]
```

- Classical-only negotiation: X25519 preferred, with P-256/P-384 as fallbacks.
- Purpose: **compatibility floor and experimental control** — it demonstrates the client
  operating with post-quantum key exchange disabled entirely, which is useful for comparing
  behaviour against the hybrid policies and for connecting to servers without hybrid support.

### Policy comparison

| Policy | Offered groups (order as configured) | Key share sent for | Baseline negotiation outcome | Probe started? | Failure mode |
|---|---|---|---|---|---|
| `PqOnly` | `X25519MLKEM768` | `X25519MLKEM768` | Hybrid mandatory | Never | Handshake fails (server alert) if server lacks hybrid support |
| `PqPreferred` | `X25519`, `X25519MLKEM768`, `SECP384R1`, `SECP256R1` | `X25519` | Server preference decides among offered groups; result recorded in the ratchet | Only when state is `ClassicalSeen` | Baseline fails only if no offered group is acceptable; probe failure is tolerated |
| `NoPQ` | `X25519`, `SECP384R1`, `SECP256R1` | `X25519` | Classical only, by construction | Never | Fails against hybrid-only servers (they need not accept pure-classical groups) |

All group implementations come from `rustls::crypto::aws_lc_rs::kx_group::{X25519,
X25519MLKEM768, SECP384R1, SECP256R1}` — verified against the source.

## Monotonic Host-State Ratchet

The ratchet lives in `src/tls/host_state.rs`. Its purpose is to let a client *earn its way*
to mandatory hybrid: it starts agnostic, records what it observes, and once hybrid capability
is proven for a host, never forgets it.

### States

| State | Meaning |
|---|---|
| `Unknown` | No handshake observation for this host yet (also the implicit state when there is no record at all — `get_state()` returns `None`). |
| `ClassicalSeen` | A baseline handshake with this host negotiated a classical group (`NegotiatedKX::Classical`, i.e. `X25519` in practice). |
| `HybridSeen` | A handshake with this host negotiated `X25519MLKEM768` (`NegotiatedKX::Hybrid`) — either a baseline or a successful hybrid-only probe. |

### What causes each state to be recorded

- **`record_handshake_result(host, negotiated_group)`** is called by `baseline()` after every
  baseline handshake: `Hybrid → record_hybrid()`, `Classical → record_classical()`,
  `Unknown →` no change.
- **`record_hybrid(host)`** is called by the background probe thread after a successful
  hybrid-only probe.
- `pq_only()` and `classical_only()` connections do **not** write state (current behaviour).

### Transitions

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Unknown : process starts (store is empty / in-memory)

    Unknown --> ClassicalSeen : baseline negotiates classical (record_classical)
    Unknown --> HybridSeen : baseline negotiates X25519MLKEM768 (record_hybrid)

    ClassicalSeen --> HybridSeen : hybrid-only probe succeeds (record_hybrid)
    ClassicalSeen --> ClassicalSeen : baseline negotiates classical again

    HybridSeen --> HybridSeen : later classical observation —\nno-downgrade guard keeps HybridSeen

    note right of HybridSeen
        Terminal state: once hybrid capability is
        proven, the state never regresses.
        Stored in memory only; lost on restart.
    end note
```

Two transition rules deserve explanation:

1. **Why a classical observation must not downgrade `HybridSeen`.** A server can negotiate
   classical for many reasons that say nothing about its hybrid capability: its own group
   preference order, a temporary configuration, or different backend hosts behind one name.
   If a single classical handshake flipped the state back, the client would oscillate between
   baseline and hybrid-only, repeatedly failing against a server it *knows* once spoke hybrid.
   `record_classical()` implements the guard explicitly:

   ```rust
   match prev_state {
       HostState::HybridSeen => self.record_hybrid(host), // keep hybrid — never downgrade
       _ => { /* insert ClassicalSeen */ }
   }
   ```

2. **How a probe upgrades `ClassicalSeen` to `HybridSeen`.** The probe thread only runs when
   the state is `ClassicalSeen`; it opens a hybrid-only connection (`pq_only()`). If that
   handshake completes, the server has *demonstrated* `X25519MLKEM768` support on a real
   connection, so `record_hybrid()` is called and the state moves forward. A failed probe
   changes nothing.

### Scope and lifetime of the state

- **In-memory only.** The store lives in a `HashMap` behind `Arc<Mutex<…>>`. It is **not
  persisted**; every process restart starts from scratch with all hosts `Unknown`.
- **Scoped by hostname string only.** `"hybrid.test:8443"` and `"hybrid.test:8444"` share one
  record keyed `"hybrid.test"`; two different ports on the same host are treated as one peer.
- **Shared across the application.** `main()` creates the store and passes `Arc::clone(&store)`
  into every `connect()` call; the baseline, the dispatch logic, and the probe thread all
  operate on the same instance under a mutex.

### Implemented vs. proposed

The state machine above — three states, no-downgrade guard, probe-driven upgrade — is
**implemented and unit-tested** (see [Tests](#tests)). Persistence, expiry (`last_updated` is
recorded but never consulted), per-port scoping, and probe deduplication are **proposed future
work**, not current behaviour.

## Connection Lifecycle and Hybrid Probing

This is the end-to-end flow for a `PqPreferred` client, matching `connect()` in
`src/tls/client.rs` and `main.rs`:

1. **Initial connection to an unknown host.** `connect()` locks the store and reads
   `get_state(host)`. For a first contact there is no record (`None`, effectively `Unknown`).
2. **Baseline TLS handshake.** `baseline()` builds a `PqPreferred` config, dials the host with
   `tcp::make_connection()`, and drives the handshake by looping
   `connection.complete_io(&mut stream)` while `connection.is_handshaking()`.
3. **Negotiated-group inspection.** `policy::negotiated_group(&connection)` classifies the
   negotiated group.
4. **Recording `ClassicalSeen` or `HybridSeen`.** `record_handshake_result()` writes the
   observation to the store (`Unknown` results change nothing). The foreground connection is
   returned for application use.
5. **Subsequent connection to a `ClassicalSeen` host.** On the next `connect()`, the stored
   state routes execution to `classical_with_hybrid_probe()`.
6. **Foreground baseline connection.** The baseline runs exactly as in steps 2–4 and remains
   fully usable — this is the connection the application talks on.
7. **Background hybrid-only probe.** `thread::spawn` starts a thread that re-checks the state
   (only `ClassicalSeen` proceeds) and calls `pq_only()`: a **new, separate TLS connection**
   whose config offers only `X25519MLKEM768`.
8. **Probe success and failure.** Success: `record_hybrid()` → `HybridSeen`, and the thread
   logs `Hybrid probe succeeded for {host}`. Failure: the error is logged
   (`Hybrid probe failed for {host}: {error}`) and the state remains `ClassicalSeen`. Either
   way the foreground connection is unaffected.
9. **`JoinHandle` ownership and joining.** `connect()` returns the probe's `Option<JoinHandle>`.
   `main.rs` keeps only the handle (letting the foreground connection drop), then `join()`s it
   and prints the final state from the store. Joining is how the demonstration observes the
   probe's outcome deterministically.
10. **Future connections when the host is `HybridSeen`.** `connect()` reads `HybridSeen` and
    calls `pq_only()` directly: no baseline handshake, no probe, and no state write. This
    enforcement path is implemented but has not been exercised in a captured end-to-end run
    (see [Experiment E](#experiment-e-subsequent-hybrid-only-enforcement)).

> **Important:** a hybrid probe establishes a **separate TLS connection**. It does not — and
> cannot — upgrade the key exchange of the already-established classical connection. Data sent
> over the earlier baseline connection was protected with the classical group only; the
> ratchet improves *future* connections.

### Concurrency and connection-lifetime considerations

- The store mutex is always taken for a short critical section (read the state, or write one
  record) and released before any network I/O.
- The probe thread and the foreground connection run concurrently; only the store is shared.
- Both the `ClientConnection` and the `TcpStream` of the foreground connection are returned to
  the caller, which controls their lifetime. Dropping them closes the socket. In `main.rs`,
  block scoping guarantees the first connection is fully dropped before the second connection
  begins — essential when testing against servers that accept only one connection at a time
  (Experiment F).
- The probe's socket and connection live inside the probe thread and are dropped when the
  thread's closure ends.

## Technology Stack

| Technology | Version (verified) | Role |
|---|---|---|
| Rust | 1.100.0 (edition 2024) | Implementation language; edition 2024 requires Rust ≥ 1.85. |
| Rustls | 0.23.48 | TLS 1.3 client: handshake state machine, certificate validation, provider API for crypto and group selection. Configured with `default-features = false`, features `std`, `aws_lc_rs`. |
| AWS-LC (via `aws-lc-rs`) | 1.19.0 | Cryptography provider: X25519, ML-KEM-768 (`X25519MLKEM768`), P-256/P-384, AEAD, signature verification. |
| `webpki-roots` | 1.0.12 | Mozilla root-CA set compiled into the client, supplementing the local test CA. |
| TLS 1.3 | RFC 8446 | Only protocol version enabled (`rustls::version::TLS13`). |
| X25519 | — | Classical ECDH group; first group offered under `PqPreferred`/`NoPQ`. |
| ML-KEM-768 / `X25519MLKEM768` | IANA `0x11EC` | Post-quantum KEM and its TLS hybrid group (X25519 + ML-KEM-768 with concatenated shared secrets); the only group offered under `PqOnly`. |
| TCP sockets | `std::net::TcpStream` | Transport under TLS; `tcp::make_connection()` dials, `complete_io()` drives TLS records over the stream. |
| `Arc` | `std::sync::Arc` | Shares one `ClientConfig` (per connection) and one `HostStateStore` (application-wide) across threads. |
| `Mutex` | `std::sync::Mutex` | Serialises access to the host-state store between the main thread and the probe thread. |
| Threads | `std::thread::spawn`, `JoinHandle` | Runs the hybrid-only probe in the background; the handle lets the application wait for the probe's outcome. |
| OpenSSL | 4.1.0 (test environment only) | `s_server` instances providing the local hybrid/classical/dual test endpoints. Not a dependency of the client itself. |

## Installation and Setup

### Prerequisites

- **Rust ≥ 1.85** (edition 2024). Development used `rustc`/`cargo` 1.100.0. Install via
  [rustup](https://rustup.rs) if needed.
- A C toolchain and build utilities for AWS-LC: on macOS the default toolchain suffices; on
  Linux, `gcc`/`clang` plus `make` are required, and depending on platform/features
  `aws-lc-sys` may also need CMake (and, when pregenerated bindings are unavailable, Go and
  NASM). See the [aws-lc-rs documentation](https://github.com/aws/aws-lc-rs) for details.
- **OpenSSL 3.5+ / 4.x** built with ML-KEM support — only needed for the local test endpoints
  (verified with OpenSSL 4.1.0).
- A `hosts` entry so the test hostname resolves (the client hardcodes `hybrid.test`):

  ```
  127.0.0.1 hybrid.test classical.test
  ```

### Building

```bash
cargo build          # debug build
cargo build --release
```

> **Note:** the local CA is embedded at compile time via
> `include_bytes!("../../../CSLv2/test-certs/ca.der")` in `src/identity/trust_store.rs`. This
> relative path resolves through the *parent* of the crate directory, so the repository
> directory must be named `CSLv2` for the build to succeed. The path is also why the
> `test-certs/` files must exist in the layout shown below before the first build.

### Test PKI (certificate and trust-store preparation)

`test-certs/` is git-ignored, so a fresh clone must generate its own PKI. The following
commands reproduce exactly the artefacts found in this repository (CA: RSA-3072,
`CN=CSLv2 Test CA`, 10-year validity; server: RSA-2048, `CN=hybrid.test`, 1-year validity,
`sha256WithRSAEncryption`):

```bash
cd test-certs

# 1. Root CA
openssl req -x509 -newkey rsa:3072 -keyout ca.key -out ca.crt \
  -days 3650 -nodes -subj "/CN=CSLv2 Test CA"

# 2. Server key and CSR
openssl req -newkey rsa:2048 -keyout server.key -out server.csr \
  -nodes -subj "/CN=hybrid.test"

# 3. Extensions file (server.ext) — must contain:
#    basicConstraints=critical,CA:FALSE
#    keyUsage=critical,digitalSignature,keyEncipherment
#    extendedKeyUsage=serverAuth
#    subjectAltName=DNS:hybrid.test,DNS:classical.test
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:hybrid.test,DNS:classical.test\n' > server.ext

# 4. Sign the server certificate (creates ca.srl)
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -extfile server.ext

# 5. DER copy of the CA — this is the file embedded into the binary
openssl x509 -in ca.crt -outform DER -out ca.der
```

The client's trust store is `webpki_roots::TLS_SERVER_ROOTS` **plus this local CA**, so the
self-signed `hybrid.test` certificate validates while real-world public hosts would also
validate.

### Running

```bash
cargo run
```

`main()` connects twice to `hybrid.test:8445` under `PqPreferred`. Against the dual-group test
server (below) the expected console flow is:

1. `First connection` — baseline handshake, then `State: ClassicalSeen`.
2. `Second connection — probe should start` — baseline handshake, then the background probe
   runs, `Hybrid probe succeeded for hybrid.test`, and after `join()`: `Final state:
   HybridSeen`.

(See [Experiment D](#experiment-d-successful-hybrid-capability-probe) for the verbatim
observed output.)

### Selecting or configuring policies

There are **no CLI arguments or environment variables**. The policy, host, and port are
constants in `src/main.rs`:

```rust
let host = "hybrid.test";
let port = 8445;

let policy_used = PqPreferred;   // change to PqOnly or NoPQ (both already imported)
```

Switching policies or targets requires editing these lines and rebuilding. `connect()` itself
handles all three policies — the rest of the code needs no changes.

## Local OpenSSL Test Environment

The development environment uses three local `openssl s_server` endpoints. These are
**local development fixtures only** — they are not production infrastructure, and the
certificates are a locally generated test PKI. All commands below were verified against
OpenSSL 4.1.0 with the repository's test certificates.

| Port | Server configuration | Purpose |
|---|---|---|
| 8443 | Hybrid-only: `-groups X25519MLKEM768` | Test mandatory hybrid negotiation |
| 8444 | Classical-only: `-groups X25519` | Test classical compatibility and failed hybrid probes |
| 8445 | Hybrid-capable: `-groups X25519:X25519MLKEM768` (server prefers classical) | Test the hybrid capability probe |

```bash
# Terminal 1 — hybrid-only server
openssl s_server -accept 8443 -tls1_3 \
  -cert test-certs/server.crt -key test-certs/server.key \
  -groups X25519MLKEM768

# Terminal 2 — classical-only server
openssl s_server -accept 8444 -tls1_3 \
  -cert test-certs/server.crt -key test-certs/server.key \
  -groups X25519

# Terminal 3 — dual-group server, classical preferred
openssl s_server -accept 8445 -tls1_3 \
  -cert test-certs/server.crt -key test-certs/server.key \
  -groups X25519:X25519MLKEM768
```

Verified endpoint behaviour (with `openssl s_client -groups …`):

- 8443 accepts `X25519MLKEM768` and rejects a classical-only offer with a `handshake_failure`
  (alert 40).
- 8444 accepts `X25519` and rejects a hybrid-only offer with a `handshake_failure` (alert 40).
- 8445, when the client offers both groups, selects **X25519** (its own preference order) —
  the property the baseline experiments rely on; when the client offers only
  `X25519MLKEM768`, it negotiates the hybrid group.

### How to test each behaviour

Set `host`/`port`/`policy_used` in `src/main.rs` accordingly, then `cargo run`:

| Scenario | Configuration | Expected result |
|---|---|---|
| PQ-only vs hybrid server | policy `PqOnly`, port 8443 | Handshake completes on `X25519MLKEM768` (Experiment A). |
| PQ-only vs classical server | policy `PqOnly`, port 8444 | Handshake fails with a TLS alert (hybrid is mandatory). |
| Classical-only client | policy `NoPQ`, port 8444 | Handshake completes on X25519. |
| PQ-preferred, first contact | policy `PqPreferred`, port 8445 | Baseline negotiates X25519 (server prefers classical); state → `ClassicalSeen` (Experiment C). |
| PQ-preferred, second contact | same, run the connection twice | Baseline again classical; background probe negotiates `X25519MLKEM768`; state → `HybridSeen` (Experiment D). |
| `ClassicalSeen` → `HybridSeen` | as above | Performed by the successful probe via `record_hybrid()`. |
| Probe failure | policy `PqPreferred`, port 8444 (classical-only server) | `Hybrid probe failed for …` is logged; state remains `ClassicalSeen`; the foreground connection is unaffected. |
| Subsequent hybrid-only enforcement | after `HybridSeen`, connect again | `connect()` takes the `pq_only()` path directly (implemented; not yet captured in an end-to-end run — Experiment E). |

Remember that host state is in-memory: each `cargo run` starts from scratch, so the
"second contact" scenarios must run within one process (as `main.rs` does with its two
connection blocks).

## Experimental Results and Validation

The experiments below were performed during development against the local OpenSSL endpoints.
Outputs are reported exactly as observed; where a log excerpt was not retained, the result is
described rather than quoted. **No performance benchmarks (latency, throughput, CPU, memory)
were taken** — none are reported, and none should be inferred.

### Experiment A: Hybrid-only handshake

- OpenSSL endpoint on port 8443 configured to support **only** `X25519MLKEM768`.
- Client configured with `PqOnly`.
- **Observed:** the hybrid-only TLS 1.3 handshake completed successfully, negotiating
  `X25519MLKEM768`.
- **Status:** experimentally confirmed during development (log excerpt not retained).

### Experiment B: Classical-only handshake

- OpenSSL endpoint on port 8444 configured to support **only** `X25519`.
- Classical-only client policy (`NoPQ`).
- **Observed:** the classical TLS 1.3 handshake completed successfully on X25519.
  Additionally, a hybrid-only (`PqOnly`) client against this endpoint fails with a
  `handshake_failure` alert — confirming that hybrid negotiation is genuinely mandatory under
  `PqOnly`.
- **Status:** experimentally confirmed during development (log excerpt not retained).

### Experiment C: Hybrid-capable server selecting classical

- OpenSSL endpoint on port 8445 configured with **both** `X25519` and `X25519MLKEM768`,
  with server preference selecting classical.
- Client using the `PqPreferred` baseline.
- **Observed:** the baseline handshake negotiated X25519 despite the server supporting the
  hybrid group, and the host state became `ClassicalSeen`.
- **Status:** experimentally confirmed during development (log excerpt not retained).

### Experiment D: Successful hybrid capability probe

**Primary end-to-end result.** Same dual-group server on port 8445; `main.rs` performing two
connections under `PqPreferred`. Observed output, verbatim:

```text
First connection
Attempting TCP connection to hybrid.test:8445
Connected to 127.0.0.1:8445
Before complete_io
After complete_io: Ok((1547, 308))
Handshake completed
Baseline: handshake completed
State: ClassicalSeen

Second connection — probe should start
Starting foreground baseline
Attempting TCP connection to hybrid.test:8445
Connected to 127.0.0.1:8445
Before complete_io
After complete_io: Ok((1547, 308))
Handshake completed
Baseline: handshake completed
Foreground baseline completed
Waiting for hybrid probe...
Background probe thread started
pq_only(): building hybrid-only config
pq_only(): starting TCP/TLS connection
Attempting TCP connection to hybrid.test:8445
Connected to 127.0.0.1:8445
Before complete_io
After complete_io: Ok((2645, 1486))
Handshake completed
pq_only(): connect_and_handshake returned
Hybrid probe succeeded for hybrid.test
Probe thread completed
Final state: HybridSeen
```

What this demonstrates:

1. **The server selected classical during baseline negotiation** even though it supports the
   hybrid group — the client's first two handshakes were classical (`complete_io` returning
   `Ok((1547, 308))` both times).
2. **A separate hybrid-only handshake succeeded** — the probe opened its own TLS connection
   and completed it (note the different byte counts, `Ok((2645, 1486))`, consistent with the
   much larger `X25519MLKEM768` key share and server reply).
3. **The client correctly upgraded its host state** — the probe thread called
   `record_hybrid()` for `hybrid.test`, moving the ratchet from `ClassicalSeen` to
   `HybridSeen`.
4. **The probe's `JoinHandle` provided deterministic coordination** — `main.rs` joined the
   thread and only then read the store, observing `Final state: HybridSeen` rather than
   racing the probe.

### Experiment E: Subsequent hybrid-only enforcement

**Expected behaviour** (implemented in `connect()`): once the state is `HybridSeen`,
`connect()` reads `HybridSeen`, bypasses the baseline path entirely, invokes `pq_only()` for a
hybrid-only connection, and does **not** start another background probe (returns
`(connection, stream, None)`).

**Status: expected but not verified.** The code path is implemented (see
[Connection Lifecycle](#connection-lifecycle-and-hybrid-probing), step 10), but no end-to-end
run or log capturing this case exists in the project records. It is documented here as
expected behaviour only — not as an experimental result.

### Experiment F: Connection lifecycle debugging

During development of the two-connection demonstration, the following issue was encountered
and diagnosed:

- The OpenSSL `s_server` instances, in this test configuration, serviced connections
  **sequentially** — a new TLS handshake was not processed until the previous connection
  closed.
- The first TLS connection was still open when the second connection was attempted.
- The second TCP connection could complete at the kernel level (the socket connected), but its
  TLS handshake remained blocked inside Rustls' `complete_io()` — the server was not reading
  from that socket yet.
- **Fix:** scoping the first connection in `main.rs` so that its `ClientConnection` and
  `TcpStream` were **dropped before the second `connect()` call** resolved the freeze.
- Additionally, **retaining the probe thread's `JoinHandle`** (instead of discarding it)
  allowed the application to `join()` the probe and observe the final state deterministically
  rather than racing it.

This was a **test-harness and connection-lifecycle issue**, not a cryptographic failure: the
handshakes themselves, classical and hybrid, behaved correctly throughout. The corresponding
fix is commit `cb93b9b` ("Fixed connection freeze") and the scoped-block structure visible in
`main.rs` today.

### Results summary

| Experiment | Client policy | Server configuration | Negotiated KX group | Host state after | Outcome |
|---|---|---|---|---|---|
| A — hybrid-only handshake | `PqOnly` | 8443: hybrid-only | `X25519MLKEM768` | *(not recorded — `pq_only()` writes no state)* | Handshake succeeded — **confirmed** |
| B — classical-only handshake | `NoPQ` | 8444: classical-only | `X25519` | *(not recorded)* | Handshake succeeded — **confirmed** |
| B′ — PQ-only vs classical server | `PqOnly` | 8444: classical-only | — (no agreement) | *(unchanged)* | Handshake failed with TLS alert — **confirmed** |
| C — capable server picks classical | `PqPreferred` | 8445: dual, classical preferred | `X25519` | `ClassicalSeen` | Baseline classical despite hybrid support — **confirmed** |
| D — successful capability probe | `PqPreferred` | 8445: dual, classical preferred | Baseline `X25519`; probe `X25519MLKEM768` | `ClassicalSeen` → `HybridSeen` | Full upgrade flow incl. verbatim log — **confirmed** |
| E — subsequent hybrid-only enforcement | `PqPreferred` | (any hybrid-capable) | expected `X25519MLKEM768` | `HybridSeen` (unchanged) | Implemented; **expected, not verified** |
| F — connection lifecycle | `PqPreferred` | 8445 via sequential `s_server` | n/a | n/a | Freeze diagnosed as harness/connection-lifetime issue; fixed — **confirmed** |

**Remaining work / not yet verified:** Experiment E end-to-end; automated regression tests for
the full connection lifecycle; any performance measurement. See
[Future Work](#current-limitations-and-future-work).

## Security Considerations and Limitations

- **TLS 1.3 handshake security.** All connections use TLS 1.3 with Rustls' standard
  certificate validation (webpki path validation against the configured roots). No cipher
  suites or protocol versions below TLS 1.3 are enabled.
- **Hybrid vs classical.** Under hybrid key exchange the session keys depend on both X25519
  and ML-KEM-768; they are protected as long as at least one of the two remains secure. Under
  a classical-only negotiation, confidentiality against a future quantum attacker depends
  entirely on the classical group.
- **HNDL motivation.** The ratchet exists because traffic recorded today may be decrypted
  later; upgrading the *group* used on future connections is the client-side lever available.
- **Limits of client-side policies.** A client policy constrains only what the client offers.
  The final group is chosen by the **server** among the offered groups. Consequently:
  - First contact cannot assume hybrid support — a hybrid-mandatory first connection would
    fail against the many classical-only servers still deployed. This is precisely why the
    baseline-first + probe design exists.
  - "PqPreferred" does not *force* hybrid on a capable server whose preference is classical
    (observed in Experiments C/D).
- **A successful probe is evidence, not proof beyond doubt, of capability.** A completed
  `X25519MLKEM768` handshake demonstrates that *that connection* negotiated the hybrid group
  with *that* endpoint — strong evidence the named host supports hybrid. Caveats: the state is
  keyed by hostname, so load-balanced or multi-backend names may behave differently per
  connection.
- **A failed probe does not prove a server lacks hybrid support.** Failure can result from
  transient network conditions, middleboxes, a backend behind a load balancer without hybrid
  support, or other non-cryptographic causes. Accordingly, the implementation leaves the state
  at `ClassicalSeen` and simply retries later.
- **This is not a downgrade-proof client.** The baseline connection offers classical groups
  and accepts a classical choice; an active attacker who can strip the hybrid group from the
  client's offer (or control the server's choice) can keep connections classical. The client
  records what it observes but does not detect or penalise downgrade behaviour. No claim of
  downgrade protection, formal verification, or production readiness is made.
- **A probe does not retroactively protect earlier traffic.** The probe creates a **separate
  TLS connection**. Any data already sent over a classical baseline connection was protected
  by that connection's classical key exchange only, and cannot be upgraded after the fact.
- **In-memory host state.** The ratchet resets on process restart (all hosts back to
  `Unknown`), and it is keyed by hostname only — different ports on the same hostname share a
  record. `last_updated` is stored but never used for expiry.
- **Certificate validation and trust-store assumptions.** The compiled-in root store contains
  the public webpki roots **plus the locally generated test CA**. This is appropriate for the
  local test environment; the embedded test CA must be removed before connecting to untrusted
  networks or production hosts. The test certificates are short-lived development artefacts
  with locally held keys.
- **Probe lifecycle and connection management.** The probe connection is owned by its thread
  and dropped at thread exit. There is no retry/backoff policy, no per-host probe
  deduplication (each `ClassicalSeen` connection spawns a probe), and no timeout on the
  handshake loop — a non-responsive endpoint can block the probe thread indefinitely (the
  blocking behaviour seen in Experiment F is one instance of this class of issue).
- **Unimplemented security features.** No certificate pinning, no revocation checking, no
  key logging controls, no persisted capability cache, and no countermeasures against
  active downgrade stripping.

## Current Limitations and Future Work

### Implemented (current state)

- TLS 1.3-only Rustls/AWS-LC client with policy-driven group configuration.
- Three key-exchange policies (`PqOnly`, `PqPreferred`, `NoPQ`).
- Per-host, in-memory, monotonic state ratchet with no-downgrade guard (unit-tested).
- Foreground baseline + background hybrid-only probe with `JoinHandle` coordination.
- Hybrid-only enforcement path for `HybridSeen` hosts (implemented; not yet end-to-end
  verified).
- Plaintext TCP framing, echo server, and chat scaffolding (unused by `main()`).

### Future work (proposed, not implemented)

- **Persistent host-state storage** — e.g. a local file or SQLite cache so observed hybrid
  capability survives restarts, with TTL/expiry based on `last_updated`.
- **Per-host probe coordination** — deduplicate concurrent probes for the same host (a
  single-flight probe per hostname), and coordinate across ports if scoping is refined.
- **Connection pooling and lifecycle management** — reuse of connections, explicit close
  semantics, and clearer ownership between foreground connections and probe threads.
- **Timeouts and error handling** — handshake read/write timeouts so a stalled endpoint cannot
  block a thread indefinitely; structured error types instead of `Box<dyn Error>`.
- **More comprehensive automated tests** — integration tests covering `connect()` dispatch for
  all states and policies, probe success/failure, and the `HybridSeen` enforcement path
  (Experiment E) against local endpoints.
- **Additional TLS server interoperability testing** — real-world servers (e.g. public
  hybrid-enabled endpoints), other TLS stacks, and HelloRetryRequest paths when a server
  selects a group for which the client sent no key share.
- **Benchmarking classical vs hybrid handshakes** — latency, CPU, and memory comparisons of
  X25519 vs `X25519MLKEM768` handshakes (including the larger key-share bytes visible in
  Experiment D's logs). **No benchmark results exist yet.**
- **Improved observability** — replace `println!` debugging with structured logging (e.g.
  `tracing`), including probe outcomes and state transitions.
- **Multiple backends / load-balanced hostnames** — the ratchet is hostname-keyed, so
  mixed-capability backends behind one name need per-identity or majority-based capability
  tracking.
- **CLI/configuration surface** — expose policy, host, and port as arguments instead of
  constants in `main.rs`.
- **TLS-secured chat** — wire the existing framing/chat scaffolding through the TLS client.

## Project Structure

```
CSLv2/
├── Cargo.toml                  # crate CSLv2 0.1.0, edition 2024
├── Cargo.lock
├── README.md
├── src/
│   ├── main.rs                 # entry point: two-connection probe demonstration
│   ├── tls/
│   │   ├── mod.rs
│   │   ├── client.rs           # configs, handshakes, policies dispatch, probe
│   │   ├── policy.rs           # KXPOLICY, group vectors, negotiated-group classification
│   │   └── host_state.rs       # HostStateStore ratchet + unit tests
│   ├── identity/
│   │   ├── mod.rs
│   │   └── trust_store.rs      # webpki roots + embedded local test CA
│   ├── transport/
│   │   ├── mod.rs
│   │   ├── tcp.rs              # TCP dialling, frame reading
│   │   ├── framing.rs          # length-prefixed frames
│   │   └── server.rs           # plaintext TCP echo server (scaffolding)
│   └── application/
│       ├── mod.rs
│       └── chat.rs             # plaintext chat loop (scaffolding)
└── test-certs/                 # git-ignored; regenerate per the setup section
    ├── ca.crt / ca.der / ca.key / ca.srl
    └── server.crt / server.csr / server.key / server.ext
```

## Tests

The project's automated tests are the unit tests in `src/tls/host_state.rs`, run with:

```bash
cargo test
```

| Test | Assertion |
|---|---|
| `hybrid_state_cannot_be_downgraded` | `record_hybrid` then `record_classical` leaves the state `HybridSeen`. |
| `unknown_to_classical` | `record_classical` on a fresh store yields `ClassicalSeen`. |
| `classical_to_hybrid` | `record_classical` then `record_hybrid` yields `HybridSeen`. |
| `unknown_to_hybrid` | `record_hybrid` on a fresh store yields `HybridSeen`. |

These cover the ratchet's transition rules. There are currently no integration tests for the
TLS paths, the probe, or the `connect()` dispatch — see [Future Work](#current-limitations-and-future-work).

## References

- RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3
- FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
- IANA TLS Supported Groups registry — `X25519MLKEM768` (0x11EC); IETF
  draft-ietf-tls-ecdhe-mlkem (hybrid X25519 + ML-KEM-768)
- RFC 7748 — Elliptic Curves for Security (X25519)
- [rustls documentation](https://docs.rs/rustls) and source (0.23.48)
- [aws-lc-rs](https://github.com/aws/aws-lc-rs) — AWS-LC bindings for Rust
- [webpki-roots](https://github.com/rustls/webpki-roots) — Mozilla root program data
