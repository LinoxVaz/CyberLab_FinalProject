# Zero-Trust Telemetry: End-to-End Payload Confidentiality over Untrusted Brokers

> **For the AI implementing this project:** read this file first for context and rationale, then read `IMPLEMENTATION_SPEC.md`, which is the binding technical specification. If the two ever disagree, the spec wins. Record any deviation in `DECISIONS.md`.

---

## 1. What this project is

This is a university project (DEI – FCTUC, Coimbra) by Luís Vaz and Pedro Costa. It studies how to keep **MQTT telemetry payloads confidential when the broker cannot be trusted**.

In MQTT, TLS protects each hop separately (publisher→broker, broker→subscriber) and ends at the broker, so the broker sees every payload in plaintext. In a zero-trust setting, the broker may be run by a third party, shared between tenants or compromised. Confidentiality therefore has to be **end-to-end at the application layer**, and the hard part is **key management**: who gets the keys, how keys are rotated, and how a subscriber's access is revoked.

The project **compares three key-management approaches** under identical conditions:

| Approach | Idea | Expected strength | Expected weakness |
|---|---|---|---|
| **Group Key** | A key server pushes a symmetric epoch key, wrapped individually for each member | Cheap encryption, simple | Rekeying cost grows with group size; revocation requires a full rotation |
| **CP-ABE** | Data keys are encapsulated under an attribute policy; an attribute authority issues attribute keys | Fine-grained access; periodic rotation needs no key redistribution | Expensive cryptography; revocation is hard (re-issuing user keys) |
| **KAS** (Key Authorization Service) | Subscribers request keys on demand; authorization is checked on every request | Revocation can be immediate | Extra requests and latency; cached keys weaken revocation |

A **TLS-only baseline** (conventional MQTT over mTLS with plaintext payloads) is included for comparison and to show that the broker can read the payloads.

The final deliverable is an IEEE-format report with experimental results. The implementation exists to produce **measurable, comparable results**. It is not a production system.

---

## 2. Experiments

| ID | Experiment | Status |
|---|---|---|
| **E0** | Normal operation + periodic key rotation: compare the baseline, Group Key, CP-ABE and KAS on end-to-end latency, crypto throughput, key generation/encapsulation cost and key-update overhead | Mandatory |
| **E1** | Subscriber revocation while publication continues: cost and effectiveness of denying access to new messages, including the limitations of cached keys | Mandatory |
| **S** | Minimal security validation: the broker cannot recover payloads, unauthorized subscribers cannot decrypt, altered messages fail integrity checks | Mandatory |
| **E2** | Late joining + historical access: a newly authorized subscriber decrypts specifically permitted historical messages | **Later** — design must allow it, do not implement yet |

---

## 3. Architecture in one picture

```
            TRUSTED  control-net                       UNTRUSTED  data-net
 ┌──────────────────────────────────────┐      ┌────────────────────────────────┐
 │ Registry (CA + Authorization Server) │      │   Mosquitto (unmodified)       │
 │ Key Server (one per run):            │      │   sees ciphertext + metadata   │
 │   gk-server | abe-authority | kas    │      │   never sees keys              │
 └──────────────────┬───────────────────┘      └───────────────┬────────────────┘
                    │ keys, authorization                      │ MQTT over mTLS
                    └──────────────┬───────────────────────────┘
                                   │
     Clients (one reusable image, role chosen by env vars), on both networks:
     publisher · sub-authorized (pool of N) · sub-revoked (E1)
     sub-unauthorized (S) · rogue (S, data-net only)
     [e2 profile, stubs only: archive · late-joiner]
```

Key points:
- The **broker is never attached to the control network**. That is how the testbed enforces "the untrusted broker never reaches key material".
- **One key service per run**, selected with Docker Compose profiles. Everything else stays identical.
- The **rogue client** acts as the active adversary. It also records everything visible on the broker, which serves as the broker's-eye view for test S1.
- Everything runs **locally on one machine** in Docker. There is no cloud and no external network (`internal: true` networks).

---

## 4. Decisions already made (and why)

These were settled in design discussions. Don't reopen them without a strong reason.

| Decision | Reason |
|---|---|
| **Python** for clients and services | Library support (paho-mqtt, pycose, cryptography, charm-crypto). The study compares approaches relative to each other, so absolute speed doesn't matter. |
| **Key management is the only independent variable** | AES-256-GCM, COSE envelopes, Ed25519 signatures, replay detection and mTLS stay constant, so differences can be attributed to one cause. |
| **Transport security is not studied** | TLS ends at the broker and can't provide confidentiality against it. mTLS is used everywhere but never varied. |
| **KAS releases a per-epoch key with caching**, with a configurable option to rotate on revocation (default off) | This makes the cached-key limitation in E1 visible and measurable, which is required. |
| **CP-ABE revocation uses an epoch attribute** (`MV<n>`). Periodic rotation and membership version are separate counters | CP-ABE has no native revocation. Keeping the counters separate means periodic rotation costs only one encapsulation, which is the property that distinguishes CP-ABE in E0. |
| **Unmodified Mosquitto, permissive ACLs** | Differences must come from the approaches, not broker changes. Access control must be cryptographic, so broker ACLs are deliberately not relied on. |
| **No adversary proxy** | It was considered and dropped from scope. The rogue client covers the active-attacker tests needed by S. |
| **Timed events come from a scenario file, not runtime commands** | Deterministic, reproducible runs. The host-side controller only uses the Docker API. |
| **No Prometheus/Grafana/cAdvisor, no management network** | Per-message JSONL logs plus `docker stats` sampling are sufficient on localhost and add less load to the system under test. |
| **Subscriber pool** (N logical subscribers in one container) | Lets key-update cost be measured as N grows without running dozens of containers. |
| **Disconnection experiment removed** | The scope was reduced to E0, E1, S, plus E2 later. |

**Explicitly out of scope:** transport-variant comparisons, topic/metadata privacy, DoS, multiple brokers, HKDF ratchets, tree-based rekeying (LKH/MLS), ABAC engines, OAuth/ACE tokens.

---

## 5. Threat model (summary)

- **Broker:** untrusted. It can read all ciphertext and metadata. It has no keys and no access to the control network.
- **Rogue client:** active. It injects altered, forged and replayed messages, and can be issued its own certificate by the CA but holds no authorization.
- **Trusted:** the publisher, authorized subscribers, the registry and the key services. Compromise of these is out of scope.
- Integrity, authenticity and replay protection are verified by subscribers. Denial of service and traffic analysis are out of scope.

---

## 6. What "good" looks like

- Results must **differ meaningfully between approaches** on the chosen metrics. If two approaches give identical numbers, the measurement is probably in the wrong place (e.g. steady-state latency instead of the window right after a rotation). The spec defines where to measure.
- Every number must be **reproducible**: fixed seeds, fixed parameters, 10–30 repetitions, recorded host specs and versions.
- **Fairness** beats optimisation. Never optimise one approach in a way the others don't get.
- Fail closed: anything that fails verification is a logged rejection, never an accepted message.

---

## 7. Where to go next

1. Read `IMPLEMENTATION_SPEC.md` fully.
2. Start with **milestone M0** (charm-crypto + pycose spike). CP-ABE installation is the biggest technical risk.
3. Follow the milestones in order. Each one ends with passing tests, an updated README "How to run" section, and entries in `DECISIONS.md`.

## 8. How to run

Requires Docker (Desktop on Windows/macOS) and Python 3.10+ on the host for the controller.

### One-time setup
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux/macOS: source .venv/bin/activate
pip install -r requirements/controller.txt -r requirements/analysis.txt pytest==8.3.4
docker build -f docker/Dockerfile --target app  -t ztt-app:latest .   # first build compiles PBC + charm (several minutes)
docker build -f docker/Dockerfile --target test -t ztt-app:test .
```

### Tests
```bash
docker run --rm ztt-app:test pytest -v     # unit tests, inside the image
pytest -m integration tests/integration -v # Docker Compose integration tests, on the host
```
CI (GitHub Actions) runs the unit tests on every push, and the integration tests on pull requests and on `main`.

### One run
```bash
python controller/run_experiment.py --approach tls_only --experiment E0 \
    --set duration_s=60 --set n_subscribers=5
```
Any config field from `IMPLEMENTATION_SPEC.md` §8 can be overridden with `--set key=value`. Use `--build` to rebuild `ztt-app:latest` first.

The run writes:
- `runs/<run_id>/`: `config.yaml` (including t0), `scenario.yaml`, the PKI and the broker's data directory.
- `results/<run_id>/`: one JSONL event log per process (`publisher.jsonl`, `sub-authorized-<logical_id>.jsonl`), `resources.jsonl` (1 Hz `docker stats`), `metadata.json` and `compose.log`.

Approaches implemented so far: `tls_only`, `gk` (Group Key with periodic rotation), `kas` (Key Authorization Service: on-demand, per-request authorization, cache TTL `kas_cache_ttl_s`), `abe` (CP-ABE AC17 on MNT224: retained signed key messages on `keys/<topic>/<kid>`, user keys only re-issued on revocation). Example:

```bash
python controller/run_experiment.py --approach gk --set duration_s=60 --set rotation_period_s=10
```

E1 (revocation) needs a scenario file, for example `scenario-e1.yaml` containing `- {t: 30, event: revoke, subject: sub-revoked}`:

```bash
python controller/run_experiment.py --approach kas --experiment E1 --scenario scenario-e1.yaml \
    --set duration_s=60 --set kas_rotate_on_revoke=false
```

The registry logs `revoked`, the key service logs `revocation_notified`, and `sub-revoked-sub-revoked.jsonl` shows what the revoked subscriber could still decrypt.

Security suite (S): `python controller/run_experiment.py --approach gk --experiment S --set duration_s=20` adds the `rogue` (broker-view recorder, parked persistent session, message injector) and `sub-unauthorized`, and writes `results/<run_id>/security.csv` (S1 canary scans of the broker view and `mosquitto.db`, S2 unauthorized subscriber, S3 one row per injected mutation). Run it with `--approach tls_only` for the S1 positive control.

A `gk` run also writes `registry.jsonl` and `gk-server.jsonl` (rotations, wrap costs, acks, control-plane bytes); a `kas` run writes `kas.jsonl` (epochs, every key request with its decision and duration, wraps); an `abe` run writes `abe-authority.jsonl` (setup, user-key generation) and the clients log `abe_encap` / `abe_decap`.

### The experiment matrix (data collection)
```bash
python controller/run_matrix.py --experiments E0 E1 S --reps 10 --dry-run   # plan and estimated time (220 runs, ~9.8 h)
python controller/run_matrix.py --experiments E0 E1 S --reps 10             # run it, unattended (benchmark first)
python controller/run_matrix.py --experiments E0 E1 S --reps 2 --prefix pilot --n 5  # a short pilot, kept separate
```
- **What runs (defaults):**
  - E0: every approach × N ∈ {5, 20, 50}, 120 s
  - E1: gk, abe, and kas with `rotate_on_revoke` false and true × TTL ∈ {15, 30} s, 90 s, revoking `sub-revoked` mid-epoch at 40.05 s
  - S: every approach, 60 s

  Rate, rotation period, warm-up and CPU limits are identical across approaches.
- **Repetitions and resuming:** repetition `r` uses seed `r`. Run ids are deterministic (`m-e0-gk-n5-r03`), so an interrupted matrix **resumes**: finished runs with an unchanged configuration are skipped. A failing run is recorded and the matrix continues. If Docker becomes unreachable, the matrix waits up to 10 min and then stops; run the same command again to resume.
- **`security_failed` is a result, not a crash:** resume never re-runs it. To repeat S runs (e.g. after fixing the harness), use `--experiments S --no-resume`.
- **Status:** `results/summary/m/matrix_status.csv` (use `--prefix` for a separate matrix, e.g. a pilot).
- **Results** (`results/summary/m/`), written at the end:
  - `runs.csv`: one row of metrics per run, with `status` `ok`, `failed` or `incomplete`
  - `e0_summary.csv`, `e1_summary.csv`: mean, median and 95 % CI per configuration over ok runs
  - `security_summary.csv`: S pass rate per approach × test
  - `bench_summary.csv` (the crypto microbenchmark runs first; skip it with `--no-bench`)
  - `plots/*.png`
- **Re-analysing** without re-running: `python analysis/analyze.py --prefix m`.
- **Collected data sets** live in `results_<name>_version/`, one per person who ran the matrix (e.g. `results_Luis_version/`, with its write-up in `ANALYSIS_Luis_version.md`). Keep data sets separate: run ids repeat across machines. To add yours:
  1. Rename `results/` to `results_<name>_version/` and `runs/` to `runs_<name>_version/`. `runs*` stays ignored: it holds the test PKI's private keys.
  2. Zip the raw logs into `results_<name>_version/raw_logs_<name>_version.zip`.
  3. Commit. `.gitignore` keeps `*.jsonl`, `*.bin` and `*.zip` under `results*/` out of git; share the zip outside the repository.
  4. To re-analyse after unzipping, run it from the repository root: `python analysis/analyze.py --results results_<name>_version --prefix m`.
- **Crypto microbenchmark** on its own: `docker run --rm -v "$PWD/results/bench:/results/bench" --entrypoint python ztt-app:latest -m bench.crypto_bench`.

### Adding a key-management approach
The payload pipeline never changes (fairness rule 1); an approach is a key service plus a pair of key providers.
1. **Providers:** implement `PublisherKeyProvider` (`start`, non-blocking `current(topic) -> (kid, key)`, `stop`) and `SubscriberKeyProvider` (`start`, `cached(kid)`, `get(kid, topic)` raising `KeyUnavailable`/`KeyDenied`, `stop`) in `keyproviders/<name>.py`. Follow the contract in `keyproviders/base.py`:
   - `cached` must return a key after `get` has succeeded
   - the `topic` argument is untrusted; authorize on the kid
   - `get` must never block the event loop
2. **Key service:** if one is needed, add `services/<name>/` (a FastAPI app built with `services.http`; the caller is `client_cn(request)`), a branch in `services/main.py`, and a compose service with its own profile on `control-net` only, mounting only its own identity.
   - Reuse `services.rotation.run_schedule` for periodic epochs.
   - Accept `POST /notify/revoked` from the registry, idempotent per `notification_id`.
3. **Wiring:**
   - Add the name to `APPROACHES` in `common/config.py`, `KEY_SERVICE_URL` in `services/registry/app.py`, and the factories in `common/pipeline.py` (`make_sender` / `make_receiver`).
   - Add the service to `KNOWN_SERVICES` and `pki/init_pki.py`.
   - Add the approach to `APPROACHES` in `controller/run_matrix.py`.
4. **Measurement and tests:** log costs as `crypto_op(op, duration_ns, bytes)` and control traffic as `ctrl_bytes`. If its revocation completion differs, extend `analysis/metrics.py`. Add provider unit tests and an integration run like `tests/integration/test_kas_run.py`.
