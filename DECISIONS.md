# Implementation Decisions

Decisions and deviations made while implementing `IMPLEMENTATION_SPEC.md`.
Each entry: **decision** — reason. Grouped by phase.

## Process

- **Phased delivery P0–P7** (spec milestones, with M2 split into P2a/P2b), one branch and PR per phase, merged only on green CI — see `docs/superpowers/specs/2026-11-28-phased-implementation-design.md`.
- **CI tiers:** unit tests inside the images on every push; short Docker Compose integration runs on pull requests (from P1). The full 10–30 repetition matrix runs only on the authors' machine, because CI runners are too noisy to measure on.
- **S3 expected rejection reasons:** modified `seq`/`kid` header → `bad_signature` (both are covered by the signature); message re-signed with the rogue's own CA-issued key → `unknown_publisher`; replayed message → `replay`. **A valid message moved to another topic** becomes `replay` for any subscriber that already saw the original, because the per-publisher replay check runs before decrypt (spec §7.1 order). The topic binding (AAD) only shows up as `decrypt_failed` for a subscriber that never saw the original. P6 must test topic binding that way (e.g. a fresh receiver, or a moved copy that arrives first), and its S3 table must expect `replay` for live moved copies (finding from the P2a review).
- **Line endings:** `.gitattributes` forces LF, because files copied into Linux images must not carry CRLF from a Windows checkout.

## P0 — M0 spike

- **Python 3.12 (`python:3.12-slim-bookworm`) for all images.** charm-crypto v0.63 supports Python 3.8–3.14, and 3.10 reached end of life in October 2026. The spec requires 3.10+ and one pinned version (fairness rule 3). The version is a single `ARG PYTHON_IMAGE` in each Dockerfile.
- **charm-crypto pinned to release v0.63, commit `1ff5c05e60b6b19e8d9344620b84bce6c161fe56`**, built from GitHub source in the `charm-build` stage. **PBC 1.0.0** from source, as charm's README requires; GMP and OpenSSL from Debian.
- **Build dependency `libfl-dev`:** PBC's configure needs flex's `yywrap`, which `--no-install-recommends` leaves out.
- **CP-ABE scheme AC17** (`charm.schemes.abenc.ac17.AC17CPABE`, assumption size 2) works. The BSW07 fallback was not needed.
- **Pairing group `BN254`** (charm's recommended curve; current estimates after exTNFS put it at about 100–110-bit security, not 128), rather than the older MNT224. Security level is not a variable in this study; state the estimate correctly in the report.
- **AC17 with an unsatisfied policy:** `decrypt` prints `Policy not satisfied.` to stdout and returns `None`; it does not raise. P4 must turn `None` into a `KeyDenied`/`decrypt_failed` rejection (fail closed) and keep that library print off the hot path (fairness rule 4). It only happens for unauthorized subscribers. Pinned by `test_ac17_unsatisfied_policy_returns_none_and_prints`.
- **Do not trust a policy string from the wire.** If the policy string carried with the ciphertext is relaxed (e.g. `(TELEMETRY or MV1)`), AC17 `decrypt` returns a *wrong* GT element with no error, and the failure only surfaces later at AES-GCM. P4 must rebuild the policy from the kid's `member_version`. Pinned by `test_ac17_tampered_wire_policy_yields_wrong_element_silently`.
- **AC17 ciphertext serialization:** `objectToBytes` cannot serialize the ciphertext's parsed `policy` tree (`BinNode`). The ciphertext is serialized without it, the policy travels as its source string, and the receiver re-parses it with `cpabe.util.createPolicy`. The user key serializes directly. Pinned by `tests/spike/test_abe_spike.py::test_ac17_serialization_roundtrip`.
- **DEK derivation:** `SHA-256(group.serialize(gt_element))` gives the same 32 bytes on both sides.
- **pycose 1.1.0, with `cbor2` pinned to 5.6.5.** cbor2 6.x decodes CBOR arrays as tuples, and pycose 1.1.0's `CoseMessage.decode` rejects them ("Bytes cannot be decoded as COSE message").
- **COSE header labels:** `publisher_id`, `seq` and `ts_ns` use text-string labels in the Sign1 protected header; pycose accepts them. `kid` uses the standard COSE `kid` label (4), holding the UTF-8 bytes of the kid string. Pinned by `test_kid_uses_standard_cose_kid_label`. Do not name a module constant `KID`: it shadows `pycose.headers.KID` and silently turns the kid into a custom label. `seq = 2**64 - 1` round-trips.
- **How tampering surfaces in pycose:** a bad signature makes `verify_signature()` return `False`; it does not raise. The envelope must check the return value, and must also treat any exception as a failure. A wrong AES key or wrong external AAD (topic) makes `decrypt()` raise. The P2a envelope maps both to logged rejections.
- **For P2a:** `CoseMessage.decode` failures, an unexpected message type (not `Sign1Message`/`Enc0Message`) or an unexpected `alg` must all map to `malformed`.
- **Spike code lives only in `tests/spike/`.** The production envelope (`common/envelope.py`) is built in P2a from these findings.

## P1 — M1: PKI, broker, tls_only baseline

- **One application image (`ztt-app`, `docker/Dockerfile`) for every client and service role**, selected by `ROLE`. It includes charm, because CP-ABE publishers and subscribers need it (P4), not only the authority. This satisfies fairness rule 3 trivially. The base image is pinned to `python:3.12.16-slim-bookworm`.
- **Per-run files are host bind mounts** under `runs/<run_id>/` (config, scenario, PKI, `mosquitto-data/`); logs go to `results/<run_id>/`. Both are git-ignored. Mounting individual files (never the whole run directory) keeps the PKI out of every container's `/config`.
- **Identity layout `pki/<container>/<logical_id>/`.** Each container mounts only `pki/<container>` at `/pki/self` (read-only); the pool sees one subdirectory per logical subscriber. The broker mounts only `pki/mosquitto/mosquitto` (`ca.crt`, `tls.crt`, `tls.key`). The CA key lives in `pki/ca-private/`, mounted nowhere. Public material for the registry is in `pki/public/<logical_id>/`. Pinned by `test_mosquitto_secrets_isolation`.
- **Key types:**
  - **TLS:** ECDSA P-256, CA-signed; CN = logical id, SAN DNS = container name, EKU server + client.
  - **Message signing:** Ed25519, with its own CA-issued `sign.crt`, so subscribers verify signatures against a CA certificate (spec §7.1).
  - **Key wrapping:** X25519.
  - Validity is 30 days, generated fresh for every run.
- **PKI file mode 0644:** isolation comes from mount scope, not file modes. The non-root `mosquitto` user must be able to read its own mounted key.
- **Crypto keys use OS randomness, not the run seed.** Fairness rule 6 governs experiment choices (payload values, msg ids). Seeding key generation would make keys predictable and add nothing to fairness.
- **`init-pki` sits behind compose profile `init`**, and the controller runs it with `docker compose run --rm init-pki` before `up`, so `up` never regenerates the PKI mid-run.
- **The controller uses the `docker compose` CLI** (up/run/logs/down), plus the Docker SDK for stats, waits and metadata. It never joins a testbed network, and both networks are `internal: true` with no published ports.
- **Mosquitto image pinned by digest** (`eclipse-mosquitto:2@sha256:fa12…`, mosquitto 2.1.4; there is no `2.1.4` tag on Docker Hub). It is still the official, unmodified `:2` image, but a re-pull can no longer change the broker in the middle of a repetition matrix. 2.1.4 warns that the bind-mounted ACL is world-readable and not owned by `mosquitto`; future versions may refuse it, which is one more reason to pin.
- **Mosquitto:** one listener on 8883 with `require_certificate`, `use_identity_as_username` and TLS 1.3; no 1883 listener (pinned by `test_no_plaintext_listener`); ACL `pattern readwrite #`. `max_inflight_messages 1000` and `max_queued_messages 100000` stop broker defaults from throttling QoS 1 traffic.
- **Config additions to spec §8:**
  - `drain_s` (default 5): subscribers keep running `drain_s` after the last deadline.
  - `topic` (default `telemetry/s0`): one telemetry topic; subscribers subscribe to `telemetry/#`.
- **Publish timing:** deadlines are `t0 + k/rate` from a `perf_counter` anchor taken at t0. A deadline more than one period in the past is skipped and logged as `publish_skipped(seq)`, so a late start never bursts.
- **`published.ts_ns` is taken after building the payload and before `protect`,** so end-to-end latency includes the protect, verify and decrypt work.
- **Extra events beyond spec §10.1:** `started`, `connected`, `stopped` (with counts) and `publish_skipped`.
- **CPU limits:** every service gets `cpus: ${CPUS_<SERVICE>:-1.0}`. The controller sets them from `cpu_limits`, defaulting to 1.0, so limits are identical across approaches.
- **Run metadata** (`results/<id>/metadata.json`) records host platform, CPU count, Python, image ids, t0 and the full config. It also records Docker's view from `docker info` (`NCPU`, `MemTotal`, kernel, OS, cgroup version). On Docker Desktop that is the VM the containers actually run in, so those are the specs to report. The offset between the host and VM clocks is not recorded yet.
- **`run_id` must match `[a-z0-9][a-z0-9._-]{0,63}`:** it becomes host paths and bind mounts, and `MIN_PAYLOAD_BYTES` assumes at most 64 characters.
- **`cpu_limits` keys must be known compose services** (`common.config.KNOWN_SERVICES`, shared with the controller). A typo would otherwise silently fall back to 1.0 and break fairness rule 2. A unit test keeps the list in sync with `pki.identities` and `docker-compose.yml`.
- **Connection events:** `connect_timeout`, `connect_failed` and `disconnected` are logged. If the publisher is not connected by t0, it keeps publishing into paho's local queue, and those messages are sent after it connects.
- **Publisher schedule is anchored at t0, not at loop entry.** A late start therefore shows up as `publish_skipped` events, and the run still ends at `t0 + duration_s`.
- **Spec §9 S1(b) and `mosquitto.db`:** with clean sessions and no retained telemetry, the broker persists no payloads, so the `tls_only` positive control would find nothing. **Resolved in P6** by an offline persistent-session subscriber (see P6).
- **Deferred to the phases that use them:**
  - the registry and key services (P2b–P4)
  - `sub-revoked` (P5)
  - `sub-unauthorized` and `rogue` (P6)
  - the `e2` stubs (P6)

## P2a — Envelope, KeyProvider, replay window, pending-key buffer

- **Envelope (`common/envelope.py`):** `Sign1(Encrypt0)`, as in spec §7.1. The subscriber side is split into steps (`open_signed`, `verify`, `open_encrypted`, `decrypt`), so the receiver applies them in the spec's order and maps each failure to its own reason.
- **Algorithms are pinned.** A Sign1 whose protected `alg` is not EdDSA, or an Encrypt0 that is not A256GCM, is `malformed`, so no algorithm confusion is possible. A missing or ill-typed header, a `seq` outside uint64, a missing kid and a missing or short IV are also `malformed`.
- **pycose key wrappers are cached by raw key bytes** (cryptography key objects are not hashable). The cost is the same for every approach.
- **IVs come from OS randomness,** for the same reason as keys (see P1); fairness rule 6 covers experiment choices, not cryptographic nonces.
- **KeyProvider protocols (`keyproviders/base.py`)** add two methods to spec §6:
  - `cached(kid)`, a synchronous lookup that decides whether a message decrypts now or waits in the pending-key buffer
  - `stop()`

  Every approach implements both, so fairness rule 1 holds. The errors are `KeyUnavailable` and `KeyDenied`. `StaticKeyProvider` (pre-loaded keys, optional delay and denials) serves the tests and the future crypto microbenchmark.
- **Publisher trust (`common/trust.py`).** Subscribers trust only the publisher certificates mounted under `/pki/publishers/<id>/sign.crt` (public material only; wired in P2b). A certificate counts only if it verifies against the CA, its CN equals the directory name (= `publisher_id`), and its key is Ed25519. A rogue with its own CA-issued certificate is therefore `unknown_publisher`, and a rogue claiming `publisher_id=publisher` fails as `bad_signature`.
- **Receive order and mapping (`common/pipeline.py`, `ProtectedReceiver`):**

  | Step | Reason on failure |
  |---|---|
  | decode | `malformed` |
  | trust lookup | `unknown_publisher` |
  | verify | `bad_signature` |
  | replay window | `replay` |
  | inner decode | `malformed` |
  | key | `key_denied` / `key_unavailable` |
  | decrypt | `decrypt_failed` |
  | telemetry parse | `malformed` |

  - An unexpected exception inside verify counts as `bad_signature`, and inside decrypt as `decrypt_failed`. Anywhere else, a catch-all makes it `malformed` (fail closed).
  - Every message gets exactly one result.
- **The replay window is checked only after the signature holds,** so forged messages never move it (`test_bad_signature_does_not_advance_window`). `seq` is marked at the replay check, so a replay of a message still waiting for its key is rejected immediately.
- **Replay window:** per publisher, of size `replay_window` (default 1024). It accepts each `seq` once if it is newer than the highest seen or unseen within the window, and rejects anything at or below `highest - size`. Memory is bounded.
- **Pending-key buffer:**
  - The limit is `pending_buffer` (default 1000) per logical subscriber; overflow is `key_unavailable`.
  - Each kid gets one `get()` call, however many messages wait for it.
  - Messages are released in arrival order, each logging `buffered(kid, seq, wait_ns)` and setting `Accepted.wait_ns`.
  - A wait longer than `key_wait_timeout_s` (default 10), or any provider error, rejects every queued message as `key_unavailable`; `KeyDenied` rejects them as `key_denied`. On shutdown, the queue is rejected and the cancellation propagates.
- **`Rejected` now carries `seq`, `publisher_id` and `kid`** where they are known, so the S-suite can match each rejection to the message it injected. `accepted` and `rejected` events log those fields too; the canary is never logged.
- **Key-fetch instrumentation lives in the shared pipeline,** not in providers, so every approach is measured the same way:
  - `key_requested(kid)`
  - `key_received(kid, duration_ns)`
  - `key_denied(kid, duration_ns)`
  - `key_request_failed(kid, error, duration_ns)`

  Every message leaving the pending buffer logs `buffered(kid, seq, wait_ns, outcome)`, where `outcome` is `released`, `key_denied` or `key_unavailable`, so the wait time of messages rejected after waiting (e.g. sub-revoked in E1) is kept.
- **No overtaking:** a message whose kid already has a fetch in flight joins that queue even if `cached(kid)` already returns the key (as in a GK push), so release order stays the arrival order.
- **Provider contract** (`keyproviders/base.py`):
  - After `get()` returns, `cached(kid)` returns the key until it is evicted.
  - `get` never blocks the loop and never swallows cancellation.
  - The `topic` argument is broker-supplied and untrusted; authorization must use the topic inside the kid.
- **Shutdown:** after `conn.stop()`, the pool yields once so that every handoff paho queued becomes a task before draining. Without that, the last messages would log `received` with no result.
- **`crypto_op` events:** `encrypt` and `sign` from the publisher; `verify` and `decrypt` from subscribers, with `duration_ns` and `bytes`.
- **Subscriber pool on asyncio:**
  - One loop runs the whole pool. Paho's network threads log `received`, then hand the bytes to the loop with `call_soon_threadsafe`.
  - Members wait for SUBACK (`subscribed` / `subscribe_timeout`) before t0, instead of CONNACK.
  - A member logs `disconnected` when it disconnects at the end of a run. Analysis must ignore that event at shutdown.
- **Publisher key provider:** it runs on a `BackgroundLoop` (an asyncio loop on a daemon thread), because GK, KAS and ABE need SSE. The publish loop stays synchronous and calls only the non-blocking `current()`.
- **Config:**
  - `replay_window`, `pending_buffer` and `key_wait_timeout_s` added.
  - `topic` must match `telemetry/<segment>[/<segment>…]`, with no MQTT wildcards and no `:`, which is the kid separator.
- **kid helpers:** `common/kid.py` provides `make_kid` and `parse_kid` for `"{approach}:{topic}:{key_epoch}:{member_version}"`.
- **The P0 COSE spike tests are retired;** `tests/unit/test_envelope.py` supersedes them. The ABE spike stays until P4.

## P2b — Group Key (gk)

- **HTTP services use FastAPI + uvicorn + sse-starlette, as in spec §4,** with TLS client-certificate verification (`ssl_cert_reqs=CERT_REQUIRED`, CA = the run's CA).
- **Client identity comes from a uvicorn protocol subclass.** Neither uvicorn 0.55 nor hypercorn 0.18 passes the verified client certificate to the app (checked in a spike). `services.http.PeerCertH11` subclasses uvicorn's h11 protocol, reads `peercert` in `connection_made`, and puts the CN in `scope["extensions"]["tls"]["client_cn"]`. The CN is the caller's identity for every authorization decision.
- **Pinned versions:** fastapi 0.165.0, uvicorn 0.55.0, sse-starlette 3.7.1, httpx 0.29.0 (the async mTLS client for SSE and REST).
- **Key wrapping (`common/wrap.py`), used by GK and later by the KAS:**
  - ECIES style: each wrap uses a fresh ephemeral X25519 key.
  - `KEK = HKDF-SHA256(ECDH, info = "ztt-wrap-v1|" + recipient_id + "|" + kid)`.
  - `AES-256-GCM(KEK, nonce, DEK, aad = kid)`.
  - Blob = `eph_pub(32) || nonce(12) || ct+tag(48)`, 92 bytes.
  - Binding the recipient and the kid means a wrapped key cannot be replayed to another member or another epoch.
- **Registry (`services/registry`):**
  - The authorization table covers `publisher`, every `sub-authorized-<i>`, and `sub-revoked` in E1 only.
  - Never authorized: `sub-unauthorized`, `rogue`, `archive`, `late-joiner` and the services.
  - Each entry has `authorized_from_epoch` / `authorized_until_epoch` (the E2 hook).
  - Only key services (CN `gk-server`, `kas`, `abe-authority`) may call `/members` or `/authorized`.
  - The registry mounts `pki/public` (public keys only).
- **GK server (`services/gk_server`):**
  - Epoch 0 is created at start-up, before t0, so the publisher has a key at t0. Then a rotation runs at `t0 + k·rotation_period_s`.
  - Each rotation: `dek_gen`, member list from the registry, one `wrap` per member, `rotation_wrapped(n, duration_ns, bytes)`.
  - Rotation is idempotent on the target epoch, including concurrent duplicates.
  - The full epoch history is kept (E2 hook).
  - `rotation_completed(epoch, n, duration_ns)` is logged once, when every member of the epoch (including the publisher) has acked. It is measured with `perf_counter_ns` inside gk-server, and it means **ack-confirmed** completion.
  - The spec metric "time until the last subscriber holds the new key" is computed in the analysis from the latest client `key_update` timestamp minus `rotation_started` (the clock is shared). It runs about 2 ms below the ack-confirmed figure.
  - Epoch 0 includes container start-up (about 200 ms) and is excluded from rotation metrics.
- **Rotation scheduler (`run_schedule`):**
  - A failed rotation (for example, the registry is unreachable) is retried every 0.5 s and logs `rotation_failed(epoch, error)` each time, so it is never silent.
  - Ticks that fell into the past during a stall are skipped and logged as `rotation_ticks_skipped`, never fired back to back.
  - The controller marks a run not-OK if any service container (broker, registry, key service) stopped before the end.
- **Keep-alive of 600 s on every mTLS service and client** (uvicorn `timeout_keep_alive`, httpx `keepalive_expiry`), the same for every approach. Without it, the 5 s defaults were shorter than any rotation period, so every ack and registry call paid a fresh mTLS handshake. That inflated ack-confirmed completion from about 7 ms to about 25 ms, and would have done the same to KAS request latency.
- **uvicorn runs with `ws="none"`:** WebSocket upgrades would bypass `PeerCertH11`'s identity wrapper.
- **Subscriber waiting on a skipped epoch:** if a push for a later epoch arrives while `get()` waits on an earlier one (the stream was down across rotations, or pushes were coalesced), the provider fetches the skipped key with `GET /keys/{kid}` instead of waiting until `key_wait_timeout_s`.
  - GK has no member version: kid = `gk:<topic>:<epoch>:0`, and revocation (P5) will bump the epoch.
- **Distribution:**
  - `GET /keys/stream` (SSE): the first event is always the caller's wrapped key for the current epoch, so a reconnect gets the current state (spec §14). Then one event per rotation.
  - `POST /keys/ack {kid}`.
  - `GET /keys/{kid}` serves a missed or historical epoch, if the caller was a member of it.
  - Callers that were never members get 403 and never receive a wrapped key (S2).
- **GK providers (`keyproviders/gk.py`):**
  - Each client holds one SSE stream and reconnects with backoff (0.2 s, doubling to 2 s), logging `stream_reconnect`.
  - Each event: `unwrap` (as a `crypto_op`), then `key_update`, then the ack POST.
  - The publisher's `current()` returns one `(kid, key)` tuple that is swapped atomically when a newer epoch arrives.
  - A subscriber's `get(kid)` waits for the push for a future epoch, and fetches `/keys/{kid}` for an epoch at or below the newest it holds. A 403 there means `KeyDenied`.
- **First key at start-up:** providers wait for it until `max(10 s, t0 − now + 5 s)`. They never fail start-up: a timeout logs `provider_start_timeout`. If the publisher still has no key, it logs `publish_skipped(reason="no_key")` and keeps its schedule.
- **Publisher trust:** clients mount only `pki/public/publisher` at `/pki/publishers/publisher`, so the rogue's certificate is never trusted.
- **`ctrl_bytes`:** logged on both ends for every control-plane message (registry, gk-server, each client). SSE pushes are counted per event.
- **Observed GK behaviour:**
  - At 10 Hz and at 100 Hz (N = 5), subscribers receive the new epoch key about 0.6 ms after the publisher, so no message waits in the pending buffer.
  - The E0 latency cost of GK after a rotation is therefore near zero on one host. Its cost is in rekeying: N wraps plus N pushes, with all acks in about 20–60 ms after the first rotation.
  - This is a result to report, not a measurement bug.
- **Controller:**
  - It waits only for client services (`CLIENT_SERVICES`).
  - It runs `compose stop -t 10` before collecting logs, so the services flush their event logs on SIGTERM.
  - `registry` has no profile and always runs; `gk-server` has profile `gk`.
  - Clients declare `depends_on` the key service with `required: false`.
- **P2a deferred items now closed:**
  - `protect()` raising before the first key now skips that publish instead of crashing the loop.
  - The `(kid, key)` swap is atomic.
  - `BackgroundLoop.stop()` cancels its pending tasks.
  - A provider start failure is logged inside `try`.

## P3 — Key Authorization Service (kas)

- **Shared code, so the approaches differ only by provider (fairness rule 1):**
  - `services/rotation.py` (`run_schedule`) drives the GK and KAS epochs identically: epoch 0 at start-up, ticks at `t0 + k·period`, logged retries, skipped stale ticks.
  - `keyproviders/sse.py` (`follow_sse`) is the one reconnect loop, used by the GK clients and the KAS publisher.
  - `common/pipeline.py` builds the protected sender and receiver through the same helpers for every approach.
- **`ctrl_bytes` convention (all approaches, both ends):** application payload bytes only, meaning the JSON body of a REST request or response, or the `data` field of an SSE event. TLS, HTTP headers and SSE framing are not counted. This replaces the P2b client-side count of SSE framing bytes.
- **Registry `/authorized`** now returns `{authorized, role, wrap_pub}` (role and key only when authorized), so the KAS makes exactly one registry call per key request.
- **KAS endpoints (`services/kas`):**
  - `GET /epochs/stream` (SSE, publisher only; admission is checked with the registry): the first event is the current `{kid, epoch}`, then one per new epoch.
  - `POST /key {kid}`: the registry is asked on **every** request, with no authorization cache. The DEK is wrapped to the caller with the same construction as GK (`common/wrap.py`).
    - every request logs `kas_request(subject, kid, decision, duration_ns)`, where `decision` is `granted`, `denied`, `unknown_kid`, `bad_request` or `authz_error`
    - a refusal gives 403 and `key_denied(subject, kid)`
    - an unknown epoch, a foreign topic, a non-kas kid or a malformed kid gives 404; it is not an authorization decision, and the registry is not called
    - an unreachable registry gives **503** (fail closed); the subscriber maps it to `key_unavailable`
  - `POST /notify/revoked {subject, notification_id}`, from CN `registry` only:
    - with `kas_rotate_on_revoke = true`, it starts a new epoch at once (`reason = revocation`), once per `notification_id`, so duplicates never make two epochs
    - with `false`, it only logs the notification
    - the registry side that sends these arrives in P5
- **The KAS wraps on every granted request.** There is no wrap cache, because that would optimise one approach only (spec §14). `crypto_op wrap` count equals granted requests.
- **KAS publisher:** it is notified over SSE, then fetches the epoch key with `POST /key`. It keeps the previous key until a fetch succeeds, retrying with backoff and logging `key_fetch_failed`. A newer announcement cancels an older in-flight fetch.
- **KAS subscriber cache:**
  - Entries are keyed by kid with a TTL of `kas_cache_ttl_s` (default: the epoch length), on a monotonic clock.
  - An expired entry is evicted on lookup, logging `key_cache_expired(kid)`. The next message then goes through the pending buffer and a fresh, re-authorized request. That is the cached-key effect E1 must show.
- **Observed E0 behaviour** (10 Hz, N = 3, period 8 s):
  - The first message of every new KAS epoch waits for the on-demand request: about 7 ms per new kid, 58 ms for the very first request, which includes connection set-up.
  - Max end-to-end latency is about 61 ms for KAS, against about 4 ms for GK, whose push arrives before the next message.
  - Median latency is the same (about 2 ms). The approaches differ in the messages right after a rotation, which is where spec §10.3 says to measure.
  - KAS request handling, registry call included, has a median of about 3.4 ms.
- **Revocation semantics for P5, fixed now because E1 depends on them:** authorization is decided **at request time**. Once the registry records a revocation, every later authorization check for that subject is refused, for the current epoch and for older ones.
  - This makes `kas_cache_ttl_s` meaningful, as spec §10.3 requires ("Cached-key effect … across `kas_cache_ttl_s` values").
  - With `kas_rotate_on_revoke = false`, a revoked KAS subscriber keeps decrypting only while its cached key is still valid, i.e. until the TTL expires or the epoch ends, whichever comes first. Its next request is then refused.
  - Revoking by `authorized_until_epoch = current` would instead keep granting the current epoch after the TTL and make the TTL irrelevant, so it is not used.
  - Historical access stays an authorization decision (§11). E2 may later grant specific past epochs explicitly.
- **Denial backoff in the shared pipeline** (`denial_backoff_s`, default 1 s; the same for every approach):
  - After `key_denied` for a kid, further messages for that kid are rejected as `key_denied` without asking the key service again until the backoff has passed. Then one new request is made.
  - Without it, a refused KAS client (sub-revoked in E1, sub-unauthorized in S2) would send one key request and one registry call per message, about 10 per second at 10 Hz. That would dominate the "request count / bytes / CPU at the key service" figures, whereas GK's refused subscriber makes almost none.
  - Every message still gets its own `rejected(key_denied)` result.
- **KAS emits `epoch_created`, not `rotation_completed`.** KAS has no push, so there is no point at which "every member holds the key". For KAS, "time until the last subscriber holds the new key" is computed in the analysis from the subscribers' `key_received` events.
- **Cold first KAS request:** each subscriber's first `POST /key` includes its TLS handshake (about 50–60 ms), whereas GK clients connect before t0. It falls inside the default 10 s warm-up; runs with a shorter warm-up must take it into account.

## P4 — CP-ABE (abe)

- **Pairing group MNT224** (user decision, 2026-11-29; it replaces P0's BN254 for ABE). At 1 CPU, AC17 costs:

  | Group | Decrypt | Encrypt |
  |---|---|---|
  | BN254 | ~126 ms | ~30 ms |
  | MNT224 | ~21 ms | ~25 ms |

  SS512 is faster but gives only about 80 bits of security, so it was rejected. With BN254, PBC's slow BN pairing would have dominated the ABE numbers. MNT224 is nominally about 112-bit; security level is not a variable in this study.
- **Decapsulation runs inline on the subscriber pool's asyncio loop** (user decision), like every other approach's crypto. The N logical subscribers share one container CPU, so after a rotation their decapsulations queue.
  - Post-rotation latency at larger N therefore includes pool CPU queueing. In a 3-member run, the post-rotation wait was 31–82 ms, against about 23 ms per decapsulation.
  - The per-subscriber ABE cost is the logged `crypto_op abe_decap`, which times decryption only, not parsing. The report must state this and must not read the pool's queueing as per-client latency.
- **Two counters:**
  - `key_epoch` is the publisher's DEK rotation, driven by the shared `run_schedule`, so it has the same timing as GK and KAS.
  - `member_version` changes only on revocation.
  - kid = `abe:<topic>:<key_epoch>:<member_version>`.
- **Encapsulation (`common/abe.py`):** a random GT element is ABE-encrypted under `(TELEMETRY and MV<mv>)`, and the DEK is SHA-256 of the serialized element.
  - Ciphertexts travel without their parsed policy; the subscriber rebuilds it from the kid's `member_version` (P0: never trust a policy string from the wire).
  - Charm's own policy check (`util.prune`) runs first, so an unsatisfied policy raises `AbeDenied` (giving `key_denied`) and charm never prints to stdout on the hot path.
- **ABE objects are serialized as CBOR with group elements stored *uncompressed*** (`common/abe.py` `dumps`/`loads`), not with charm's `objectToBytes`.
  - charm compresses points, and decompressing one MNT224 G2 element costs about 13 ms. An AC17 ciphertext holds three, so parsing alone took 40–50 ms and had been logged as "decapsulation". This was a P4 review finding.
  - Uncompressed parsing costs about 0.01 ms. The trade-off is size: the ciphertext is 1450 bytes and a user-key push is 2024 bytes. Both are reported as the ABE key-update bytes.
  - `abe_decap` now times decryption only, with an `outcome` field (`ok`, `denied` or `error`), so fast policy-check denials do not skew the medians.
  - User keys and pk are base64-encoded once in JSON. Before, charm's own base64 was wrapped again, which inflated key-update bytes by about 33%.
- **Key messages are signed:** COSE Sign1 with the publisher's Ed25519 key, `seq = key_epoch`, payload CBOR `{kid, ct}`, and the protected header `type = "key"`. They are retained on `keys/<topic>/<kid>` (QoS 1).
  - **Domain separation:** telemetry carries no `type` header. `ProtectedReceiver` rejects any non-telemetry Sign1 as `malformed` **before** the replay check, so a key message replayed onto a telemetry topic cannot burn a seq. `open_key_message` requires `type = "key"`.
  - Subscribers ignore any message on a `keys/` topic that reaches the telemetry callback (for example, a late one after unsubscribe).
  - They travel through the untrusted broker, so subscribers verify them against the publisher trust store. GK and KAS get the same integrity from mTLS.
  - A forged, replaced or mismatched message is ignored (`key_message_rejected`) and re-fetched every 0.2 s, bounded by `key_wait_timeout_s`. It is never used to derive a DEK.
  - Retained key messages accumulate in `mosquitto.db`. They are ciphertext only, which matters for the S1 scan.
- **The publisher publishes the retained key message before switching to the new kid,** so the key exists on the broker before any telemetry that uses it.
- **`KeyChannel` (`clients/keychannel.py`):** providers publish and fetch retained key messages on the member's own MQTT connection.
  - Key topics have their own paho callbacks, so telemetry still arrives only through `on_message`.
  - Key-message bytes are logged as `ctrl_bytes` (`path = keys/<topic>/<kid>`; out on publish, in on receipt).
- **Start-up order:** the publisher now connects to MQTT before starting its key provider, for every approach, because ABE publishes its epoch-0 key message before t0.
- **Public parameters (`GET /params`) are fetched with retry and backoff** (`params_fetch_failed`), because the authority may still be starting. The first integration run failed exactly this way: the publisher never got a key.
- **Authority (`services/abe_authority`):**
  - `setup()` runs once at start-up. User keys are generated once per subscriber (`abe_keygen`), and **never on periodic rotation**: a 25 s run with 4 epochs had 3 keygens for 3 subscribers.
  - Keys are delivered by push over mTLS SSE (`/userkey/stream`), like GK. `/version/stream` tells the publisher the current `member_version`.
  - `POST /notify/revoked` (registry only) bumps `member_version` once per `notification_id` and issues new keys to every remaining subscriber. The revoked subject is excluded explicitly, even if the registry has not updated its table yet.
  - Revocation retries user-key re-issue until the registry answers (`issue_failed`), so a bumped `member_version` is never left without keys.
  - On a new `member_version`, the publisher rotates at once under the new policy.
  - **A revoked subscriber gets a key-less event** `{member_version, key: null}` on its still-open user-key stream. It then knows the version moved on, uses its newest key, and fails the policy check immediately (`key_denied`): spec S2/E1's "ABE decryption fails for missing attributes". Without this it would wait `key_wait_timeout_s` and end `key_unavailable`, as GK does. The denial backoff then limits further attempts.
  - The registry side that sends notifications is P5.
- **Observed E0 behaviour** (10 Hz, N = 3, period 8 s; after the serialization fix):
  - `abe_encap` ≈ 27 ms per rotation (publisher)
  - `abe_decap` ≈ 23 ms per member per new kid
  - `abe_keygen` ≈ 30 ms per user key
  - the first message after a rotation waits 31–82 ms, depending on the member's place in the pool queue, against about 10 ms for KAS and 0 for GK
  - max end-to-end latency: 70–95 ms (ABE), about 74 ms (KAS), about 6 ms (GK)
  - before the fix, ABE showed about 60 ms decap and 150–210 ms waits, two-thirds of which was point decompression

## P5 — E1: subscriber revocation

- **The registry applies the scenario** (`scenario.yaml`, mounted read-only) at `t0 + t`:
  - A `revoke` marks the entry revoked. From then on `/authorized` refuses the subject for every epoch and `/members` leaves it out, i.e. revocation at request time (P3).
  - It logs `revoked(subject, notification_id, t)`.
  - **Only after that** does it notify the active key service. The order is pinned by `test_table_updated_before_notify`.
  - Other event names are logged as `scenario_event_ignored`. Events after `duration_s + drain_s` are logged as `scenario_event_skipped`.
- **Notifications:** `POST /notify/revoked {subject, notification_id}` to gk-server, kas or abe-authority, according to the approach; tls_only has none. The registry identifies itself by its certificate CN.
  - `notification_id = "<scenario index>:<subject>"`.
  - It is retried every 0.5 s with the same id until a 2xx (`notify_failed`, then `notified`).
  - Every receiver is idempotent per id, so delivery is exactly once.
- **gk-server `/notify/revoked`:** it rotates immediately (`rotation_started(reason = revocation)`) through the shared `rotate_until_done`. The new epoch's member list comes from the registry, which already excludes the subject. History is kept.
- **`sub-revoked`** (compose profile `e1`) is the same client image and role as the pool, with one logical id and its own identity directory. It keeps subscribing and trying to decrypt after revocation, as spec §5.2 requires. The registry authorizes it at start-up only in E1.
- **Scenario input is validated:**
  - A `revoke` without `subject` fails at load time (`load_scenario`).
  - A revoke for an unknown or already-revoked subject logs `scenario_event_invalid` and sends **no** notification, so there is no spurious rotation or bump.
- **The notifier connection is warmed before the first event** (`notifier_warm`): any HTTP answer from the key service opens the mTLS connection, and keep-alive keeps it (P2b). Otherwise the first notification would pay a cold handshake (18–23 ms), inflating every approach's revocation cost.
- **GK revocation target is chosen under the rotation lock** (`GroupKeyManager.rotate_next`). Before, a revocation that arrived while a periodic rotation was still fetching its member list targeted the same epoch and was silently dropped, leaving the revoked member with the current key for a whole period. It now always gets its own, later epoch, whose member list excludes the subject. Pinned by `test_revocation_during_periodic_rotation_is_not_swallowed`.
- **ABE streams follow the *issued* member_version** (`issued_version`, set when `issue_all` completes), not the bumped one.
  - Before, a member that (re)connected during the re-issue window got the revoked member's key-less event and never received its new key.
  - The publisher's `/version/stream` also announces a version only once every member holds its key.
- **Revocation cost: definitions for P7**, all measured from the registry's `revoked` event (one shared host clock):
  - **GK:** the latest `key_update` for the revocation epoch among the publisher and the remaining subscribers. gk-server's `rotation_completed` is the ack-confirmed variant (about 2 ms later).
  - **ABE:** the latest of the remaining subscribers' `key_update(member_version = new)` and the publisher's `key_update` for its first kid with the new member_version.
  - **KAS with `rotate_on_revoke = true`:** the publisher's `key_update` for the revocation epoch. Subscribers fetch the new key lazily, on their next message, so no "all members hold it" moment exists. Their on-demand fetch is part of the E0-style post-rotation wait, not of the revocation cost.
  - **KAS with `rotate_on_revoke = false`:** zero; no key state changes on revocation.
  - **Key-service CPU:** the sum of `crypto_op` durations in the service log for the revocation (wraps; keygens; DEK generation). The 1 Hz `docker stats` samples are too coarse for events of 17 µs to 100 ms.
  - **Key-update bytes:** the sum of `ctrl_bytes` between `revoked` and the completion point.
- **Observed E1 behaviour** (revoke at t = 13.05 s, between two publish ticks; rotation period 10 s; 10 Hz; N = 2; `key_wait_timeout_s = 3`; KAS TTL = period; after the fixes above):

  | Approach | Exposure after `revoked` | Messages still decrypted | Then rejected as | New key state complete after `revoked` |
  |---|---|---|---|---|
  | GK | 0 s | 0 | `key_unavailable` | 5.2 ms (all members hold the revocation-epoch key) |
  | KAS, `rotate_on_revoke = false` | **6.95 s** | **70** | `key_denied` | n/a (no key change); 9 refused requests from the revoked client, held back by the denial backoff |
  | KAS, `rotate_on_revoke = true` | 0 s | 0 | `key_denied` | 13.1 ms (publisher holds the revocation-epoch key) |
  | ABE | 0.05 s | 1 | `key_denied` | 99 ms (N new user keys issued and held, publisher re-encapsulated) |

  - The KAS `false` row is the cached-key limitation E1 must show: exposure lasts until the cached key's TTL expires or the epoch ends, whichever comes first (here, the epoch end at t = 20 s). With the default TTL = period, the two coincide; a TTL sweep only shows the TTL effect for TTL < period.
  - ABE's exposure is its re-issue plus re-encapsulation time: the message decrypted after revocation was published 50 ms after it, before the publisher switched.
  - GK's revoked subscriber ends as `key_unavailable`, because it waits for a push that never comes; KAS and ABE refuse explicitly. This is a property of each approach, not of the pipeline.
- **E1 runs from the integration tests are named `e1-*`.** P7 still groups runs by `metadata.json` `config.experiment`, never by name.

## P6 — S: security validation suite

- **Three S-only services** (compose profile `s`, the same client image):
  - `sub-unauthorized` is the pool's subscriber role with its own identity; it subscribes to `telemetry/#`, requests keys and tries to decrypt (S2).
  - `sub-topicbind` is an **authorized** subscriber that subscribes only to `telemetry/moved` (user decision, 2026-11-29). It is the "fresh receiver" that P2a asked for: it never sees an original, so a valid message moved to its topic passes the signature and replay checks and fails on the topic AAD (`decrypt_failed`). The pool still sees the moved copy as `replay`. The subscriber role gained a `SUBSCRIPTION` variable (default `telemetry/#`) for this.
  - `rogue` is a new client role on **data-net only**, mounting only its own identity (pinned by `test_untrusted_parties_never_on_control_net`).
- **Registry in S runs:** `sub-topicbind` is authorized; `sub-unauthorized` is a **guest**: a known identity that is never authorized for any epoch and never in a member list, for every approach. `/authorized` now reports the role of guests (still `authorized: false`, no `wrap_pub`), so the ABE authority can recognise them. GK and KAS look only at `authorized` and `/members`, so for them a guest is simply refused.
- **S2 for CP-ABE: a guest key without the TELEMETRY attribute** (user decision, 2026-11-29).
  - The spec expects "ABE decryption fails for missing attributes". A client the authority refuses outright never holds a key and can only time out (`key_unavailable`), which tests authorization, not ABE.
  - Instead the authority issues a guest one AC17 user key for `{GUEST, MV<member_version>}` (`Authority.issue_guest`, idempotent, logged as `abe_keygen(guest = true)` and `guest_key_issued`). It satisfies only half of `(TELEMETRY and MV<mv>)`, so every decapsulation fails charm's policy check (`abe_decap outcome = denied`, then `key_denied`).
  - Guests get `/params` and `/userkey/stream`, never `/version/stream`, and are never part of a revocation re-issue.
- **S2 per approach, as observed** (25 s, 10 Hz):
  - GK: `/keys/stream` refused with 403; no wrapped key ever received; every message `key_unavailable` after `key_wait_timeout_s`.
  - KAS: every `POST /key` denied (25 requests in 25 s, held to one per second by the denial backoff).
  - ABE: 1 guest key, 25 decapsulations, all `denied`.
- **S1(b): offline persistent session.**
  - Before t0 the rogue connects a second client, `rogue-offline` (clean_session = false), subscribes to `telemetry/#` at QoS 1 and disconnects.
  - The broker then queues every telemetry message for that session and writes the queue to `mosquitto.db` when it stops (the controller's `compose stop` sends SIGTERM). The broker configuration is unchanged.
  - The database is then about 140 KB of payloads instead of 47 empty bytes, so the scan tests what the broker really stores: 253/253 canaries for `tls_only`, 0 for gk, kas and abe.
- **S1(a): the rogue's capture** (`#`, every message it sees on the broker, the broker's-eye view) is written to `runs/<run_id>/capture/rogue-capture.jsonl`, **not** `results/`.
  - In `tls_only` it holds the canary, and no result file may (spec §14). Payloads are base64 there; the evaluator decodes them before scanning.
  - A third S1 check fails if any file in `results/` contains the canary, so S1 cannot pass for the wrong reason.
- **S3 injection** (`clients/rogue.py`, mutations in `common/tamper.py`):
  - Triggered by a scenario event `{t, event: inject}` (spec §8, client-side events). The controller adds one at the middle of the measured window when an S run has none (`with_default_events`). The registry logs it as `scenario_event_ignored`.
  - Each case uses **its own captured message**, so every rejection maps to exactly one case by `(publisher_id, seq)`. Mutations edit the COSE structures with cbor2 and change exactly one thing.
  - Cases and expected reasons are in `common/s_suite.py`, shared by the rogue and the evaluator:

    | Case | Expected |
    |---|---|
    | verbatim replay | `replay` |
    | ciphertext bit flip, signature bit flip, modified `seq`, modified `kid` | `bad_signature` |
    | re-signed with the rogue's key as `rogue` | `unknown_publisher` |
    | signed with the rogue's key, claiming `publisher` | `bad_signature` |
    | truncated | `malformed` |
    | moved to `telemetry/moved` | `replay` (pool), `decrypt_failed` (`sub-topicbind`) |

  - Logged as `injected(round, case, topic, publisher_id, seq, bytes)`, never with the payload.
  - `tls_only` gets the attacks that make sense without an envelope: verbatim replay, a forged plaintext message with `seq = 10^9`, and the moved copy. All are accepted; those rows are `INFO`, not PASS or FAIL.
- **Evaluation (`controller/security.py`) runs on the host after `compose down`** and writes `results/<run_id>/security.csv` (`run_id, approach, test, case, receiver, expected, observed, result`; `result` is PASS, FAIL or INFO).
  - An S3 case passes only if **every** receiver in the group rejects that injection exactly once with the expected reason, and never accepts it beyond the original's one legitimate acceptance.
  - It never raises on unexpected input; anything unexpected becomes a FAIL row. The controller prints a PASS / FAIL / INFO summary.
- **E2 stubs:** `archive` and `late-joiner` exist under profile `e2`, with a `stub` role that logs `started` and `stopped` and exits (spec §11).
- **Observed S results** (25 s, 10 Hz, N = 2, rotation 8 s):
  - gk, kas, abe: 16/16 checks PASS each.
  - `tls_only`: the S1 canary is present in the capture and in `mosquitto.db` (PASS, the positive control), and every S2/S3 attack is accepted (INFO).
