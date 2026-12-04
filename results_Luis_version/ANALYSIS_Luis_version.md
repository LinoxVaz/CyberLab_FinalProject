# Experimental Results and Analysis — Luis_version data set

> Source data: `results_Luis_version/` (matrix prefix `m`, 220 runs, 10 repetitions), collected
> 2026-12-01 22:40 → 2026-12-02 08:32 on one host. Every number below comes from
> `results_Luis_version/summary/m/*.csv` and can be regenerated with
> `python analysis/analyze.py --results results_Luis_version --prefix m`.
> Values are the **mean over 10 repetitions with a 95 % confidence interval** in brackets
> (Student t, n − 1 = 9), unless stated otherwise. Latency percentiles are computed per run and then averaged.

---

## 1. Experimental setup

### 1.1 Testbed

| Item | Value |
|---|---|
| Host | Intel Core i7-13620H (6 performance + 4 efficiency cores, 16 threads), 32 GB RAM, Windows 11 Pro, mains power |
| Container runtime | Docker Desktop 28.4.0, WSL2 VM (kernel 5.15.167.4), 16 vCPU, 15.5 GiB visible to containers, cgroup v1 |
| Broker | Eclipse Mosquitto 2.1.4, unmodified, pinned by digest (`eclipse-mosquitto:2@sha256:fa12…`) |
| Application image | `ztt-app:latest` `sha256:3254330f…`, Python 3.12 — the **same image for all 220 runs** |
| CPU limit | 1.0 CPU for every container, identical across approaches |
| Networks | `control-net` (trusted: registry, key service) and `data-net` (untrusted: broker); both `internal`, the broker is never attached to `control-net` |

Because every container runs inside the same VM and therefore reads the same kernel clock,
one-way latency (`published` → `accepted`) needs no cross-host clock synchronisation.

### 1.2 Constant parameters (identical for all approaches)

| Parameter | Value |
|---|---|
| Payload pipeline | AES-256-GCM in COSE `Encrypt0`, signed with Ed25519 (`Sign1`), replay window 1024; `tls_only` sends plaintext |
| Transport | MQTT 3.1.1 over mTLS (port 8883), QoS 1 |
| Publish rate / payload | 10 Hz, 256 B telemetry |
| Rotation period | 30 s |
| Warm-up / drain | 10 s / 5 s |
| Seeds | repetition *r* uses seed *r* (1…10) |
| Startup | t0 is set 30 s ahead before the stack is started; every run had all subscribers keyed before warm-up ended (`ready_delay_s` = 0 in 220/220 runs) |

### 1.3 Experiment matrix

| Experiment | Configurations | Duration | Runs |
|---|---|---|---|
| **E0** Normal operation + periodic rotation | {tls_only, gk, kas, abe} × N ∈ {5, 20, 50} | 120 s (3 rotations per run, at 30/60/90 s) | 120 |
| **E1** Revocation during publication | gk, abe, kas × {`rotate_on_revoke` = false, true} × TTL ∈ {15, 30} s; N = 5; `sub-revoked` revoked at t = 40.05 s (mid-epoch) | 90 s | 60 |
| **S** Security validation | {tls_only, gk, kas, abe}; N = 5 | 60 s | 40 |
| Crypto microbenchmark | isolated container, 1 CPU, no network; 200 iterations (20 for ABE, 6 for ABE revocation) | — | 1 |

The matrix interleaves approaches within each repetition (repetition is the outer loop), so slow host drift over the night affects all approaches evenly.

### 1.4 Data quality

* **220 / 220 runs completed and passed the analysis' completeness checks**:
  * every container exited 0
  * every client log ends with `stopped`
  * N pool logs per run
  * messages were published in the measured window
  * in E1, a `revoked` event and pre-revocation acceptances by `sub-revoked`
* **No lost messages** in any run.
* **No partially distributed rotation:** all 270 E0 rotations of the protected approaches (90 runs × 3) reached every member.
* **No censored E1 exposure:** the last message the revoked subscriber accepted was never at the end of the run.
* **Measured deliveries:** about 3.30 M in E0, 0.24 M in E1 and 0.10 M in S.
* **Re-analysis is exact:** recomputing the summaries from the raw logs reproduces the stored CSVs byte for byte.

---

## 2. E0 — Normal operation and periodic key rotation

### 2.1 Steady-state end-to-end latency

**Table 1 – End-to-end latency over all measured messages (ms).**

| Approach | N = 5 median | N = 5 P95 | N = 20 median | N = 20 P95 | N = 50 median | N = 50 P95 |
|---|---|---|---|---|---|---|
| tls_only | 10.1 [9.7, 10.5] | 24.1 [23.9, 24.4] | 30.2 [28.3, 32.1] | 58.1 [57.4, 58.8] | 86.6 [68.3, 105] | 603 [310, 897] |
| gk | 19.5 [18.2, 20.9] | 38.7 [38.3, 39.0] | 40.0 [37.7, 42.3] | 85.0 [76.9, 93.2] | 99.2 [80.9, 118] | 603 [533, 674] |
| kas | 19.8 [18.7, 20.9] | 38.7 [38.3, 39.1] | 41.2 [39.8, 42.5] | 92.0 [83.2, 101] | 93.6 [88.2, 99.0] | 714 [606, 823] |
| abe | 19.8 [17.6, 22.0] | 39.3 [38.9, 39.6] | 36.5 [29.0, 43.9] | 98.4 [84.3, 112] | 160 [129, 191] | 3020 [2600, 3440] |

*Figures: `plots/e0_lat_median_ms_n{5,20,50}.png`, `plots/e0_lat_p95_ms_n{5,20,50}.png`.*

**Observations.**

1. **Outside rotations, the three protected approaches have the same latency.**
   * At N = 5 their medians (19.5–19.8 ms) and P95s (38.7–39.3 ms) fall within each other's confidence intervals.
   * This is the expected consequence of the fairness design: GK, KAS and CP-ABE share one payload pipeline, and with per-epoch keys the steady-state path contains no key-management work.
   * The microbenchmark confirms it: protect + unprotect costs 455–497 µs per message for all three (§5).
2. **The gap between the protected approaches and the plaintext baseline (≈ 9.5 ms at N = 5) is larger than the cryptographic cost alone.**
   * Per message, the crypto is about 0.5 ms.
   * In the testbed, all N logical subscribers share one event loop in the pool container and process each message one after another. Member 0 sees a median of ≈ 13 ms, members 1–4 ≈ 20–22 ms. The extra per-message work is therefore amplified by queueing inside the pool.
   * The gap is a property of the shared pipeline, identical for every approach. Report it as the overhead of application-layer protection in this testbed, not as a key-management difference.
3. **At N ≥ 20, the overall P95 also reflects the rotation windows.**
   * About 5 % of the measured messages fall in the 2 s after a rotation.
   * Where an approach's post-rotation latency is high (CP-ABE), it shows up in the overall P95: 98 ms at N = 20 and 3.0 s at N = 50.

### 2.2 Latency right after a rotation (where the approaches differ)

**Table 2 – Latency in the 2 s after each rotation (ms).**

| Approach | N = 5 median | N = 5 P95 | N = 20 median | N = 20 P95 | N = 50 median | N = 50 P95 |
|---|---|---|---|---|---|---|
| gk | 19.8 [17.8, 21.7] | 38.0 [37.3, 38.8] | 38.5 [35.7, 41.3] | 94.9 [77.9, 112] | 89.9 [68.1, 112] | 628 [451, 805] |
| kas | 21.2 [19.3, 23.1] | 41.8 [39.9, 43.6] | 41.4 [38.9, 43.9] | 111 [97.8, 124] | 162 [71.4, 252] | 905 [534, 1280] |
| abe | 22.2 [19.8, 24.5] | **116 [91.2, 141]** | 113 [30.7, 195] | **843 [642, 1040]** | 2980 [2740, 3220] | **4500 [3970, 5030]** |

*Figure: `plots/e0_lat_post_rot_p95_ms_n{5,20,50}.png`.*

**The approaches rank GK < KAS < CP-ABE at every group size.**
* **GK:** rotation does not affect latency at N = 5 (38.0 ms P95 after a rotation vs 38.7 ms overall). The pushed wrapped key reaches every member within ≈ 11 ms of the publisher's switch, so it is usually present before the first message under the new key is processed.
* **KAS:** at N = 5 the cost is small (+3 ms on the P95).
* **CP-ABE:** the P95 grows 3.1× over GK at N = 5, 8.9× at N = 20 and 7.2× at N = 50. Subscribers buffer messages under the new kid until their own decapsulation finishes.

### 2.3 Key-update overhead per rotation

**Table 3 – Key distribution and control-plane cost per rotation.**

| Approach | N | Distribution lag¹ (ms) | Control bytes | Control messages | Key-generation cost² (ms) |
|---|---|---|---|---|---|
| gk | 5 | 11.4 [6.9, 15.9] | 2 380 | 19 | 3.26 [2.31, 4.21] |
| gk | 20 | 37.0 [20.7, 53.3] | 8 360 | 64 | 7.40 [4.30, 10.5] |
| gk | 50 | 256 [115, 396] | 20 330 | 154 | 11.5 [6.53, 16.6] |
| kas | 5 | 96.9 [84.2, 110] | 2 403 [2 315, 2 490] | 19.3 | 0.04 (DEK) + 12.6 [10.4, 14.9] per request³ |
| kas | 20 | 187 [165, 210] | 8 182 [8 153, 8 211] | 64.1 | 0.03 + 42.3 [36.9, 47.7] per request³ |
| kas | 50 | 686 [388, 983] | 21 400 [19 840, 22 970] | 167 | 0.01 + 157 [118, 196] per request³ |
| abe | 5 | 242 [213, 271] | 8 055 | 5 | 67.0 [53.5, 80.5] (one encapsulation) |
| abe | 20 | 984 [890, 1 080] | 32 220 | 20 | 49.6 [36.9, 62.2] |
| abe | 50 | 4 370 [4 070, 4 680] | 80 550 | 50 | 43.6 [37.5, 49.8] |

¹ From the publisher's first use of the new key (`key_update`) until the last subscriber holds it.
² GK: DEK generation + N wraps at the key server. KAS: DEK generation at epoch start. CP-ABE: one `abe_encap` at the publisher.
³ Server-side handling time of one key request, measured in the run. The wrap inside it costs 0.09 ms (§5), so the rest is request handling and queueing at a 1-CPU service when N requests arrive together.

*Figures: `plots/e0_distribution_lag_ms_n*.png`, `plots/e0_ctrl_bytes_per_rotation_n*.png`, `plots/e0_keygen_cost_ms_n*.png`.*

**Observations.**

* **Group Key**
  * It has the cheapest and fastest distribution: 11 ms at N = 5.
  * Its server-side rekey cost grows linearly with the group. The microbenchmark gives ≈ 90 µs per member (0.43 / 1.78 / 4.50 ms for N = 5 / 20 / 50).
  * Control traffic grows as 3N + 4 messages and ≈ 400 B per member.
* **KAS**
  * Its control traffic is the same as GK's, because every member fetches one wrapped key per epoch.
  * Its distribution is pull-based. Members request the new key on demand, so the N requests reach the KAS together and queue: per-request handling grows from 12.6 ms to 157 ms and the distribution lag from 97 ms to 686 ms.
* **CP-ABE**
  * It shows its distinguishing property: **the cost of a rotation for the data owner does not depend on N**. The publisher performs one encapsulation (≈ 44–67 ms in-run, 30 ms in the benchmark), and the attribute authority does no per-rotation work.
  * The burden moves to the subscribers. Each member must run a decapsulation (≈ 30–53 ms), and each receives ≈ 1.6 KB per rotation. That is 3.4–4× the bytes of GK, although in only N messages (one retained key message per member).
  * In-run encapsulation costs differ between configurations more than their CIs suggest (67 vs 44 ms), although the operation is independent of N. We attribute this to host-level noise (frequency scaling on a hybrid CPU) rather than to the approach.

### 2.4 Resource usage

**Table 4 – Mean CPU (% of one core) and peak memory (MB), N = 5 (pool figures per logical subscriber).**

| Approach | Publisher CPU | Pool CPU / client | Pool mem / client | Key service CPU | Key service mem | Broker CPU |
|---|---|---|---|---|---|---|
| tls_only | 2.91 | 3.96 | 6.3 | — | — | 2.16 |
| gk | 5.80 | 5.95 | 7.9 | 0.69 | 44.5 | 2.27 |
| kas | 5.79 | 5.99 | 7.8 | 0.71 | 42.1 | 2.30 |
| abe | 6.12 | 6.02 | 9.1 | 0.61 | 48.2 | 2.29 |

*Figure: `plots/e0_cpu_per_client_n*.png`.*

* Application-layer protection costs about +3 percentage points of CPU at the publisher and +2 points per subscriber, the same for all three approaches.
* Key-service CPU is below 1.3 % of a core in every E0 configuration.
* CP-ABE adds ≈ 7 MB to the publisher and ≈ 1.2 MB per subscriber (the pairing library).
* The broker's load is the same for the three protected approaches (2.27–2.30 % at N = 5, 5.5–5.9 % at N = 50). This is expected, since it only forwards opaque ciphertext of nearly equal size (439–440 B for every protected approach vs 256 B plaintext).

### 2.5 Scalability caveat (N = 50)

All N logical subscribers run in **one** single-threaded process limited to one CPU. Its median CPU use is:

| | N = 5 | N = 20 | N = 50 |
|---|---|---|---|
| tls_only | 19 % | 57 % | **86 %** |
| gk, kas, abe | ≈ 28 % | 59–64 % | **95–98 %** |

At N = 50, the 90th-percentile sample exceeds 100 % for every approach.

* **At N = 50 the pool is CPU-saturated even without cryptography.** This is why the plaintext baseline's P95 (603 ms) equals GK's. Absolute latencies at N = 50 therefore include queueing in the subscriber emulator and overstate what N independent devices would see.
* **CP-ABE is hit hardest.** Its N decapsulations run one after another on one core: 50 × ≈ 50 ms ≈ 2.6 s of CPU per rotation, which with the telemetry backlog produces the 4.4 s distribution lag. In-pool decapsulation time also rises with N (30.2 → 34.4 → 52.7 ms) against 25.9 ms in isolation, which is contention, not cryptography.
* **On real devices each subscriber would decapsulate in parallel in ≈ 30 ms.** The CP-ABE distribution lag in Table 3 is best read as the total subscriber-side work per rotation.
* **The ranking (GK < KAS < CP-ABE) holds at every N.** N = 5 and N = 20 give the cleanest comparison.

---

## 3. E1 — Subscriber revocation during publication

`sub-revoked` is revoked at t = 40.05 s. That is mid-epoch (epoch 1 runs 30–60 s), after it has fetched the current key, and between publish ticks. The publisher keeps publishing at 10 Hz throughout.

**Table 5 – Revocation effectiveness and cost (N = 5).**

| Approach / mode | Exposure⁴ (s) | Msgs decrypted after revocation | Revocation complete⁵ (ms) | Key-service crypto (ms) | Control bytes | How the revoked subscriber is cut off |
|---|---|---|---|---|---|---|
| gk | 0.009 [0.002, 0.015] | 0.6 [0.2, 1.0] | 54.9 [43.7, 66.2] | 3.6 [2.4, 4.9] | 2 292 | never receives the next key (`key_unavailable`) |
| kas, rotate-on-revoke, TTL 15 s | 0.010 [0.001, 0.019] | 0.6 [0.2, 1.0] | 39.2 [29.1, 49.3] | 0.64 [0.43, 0.85] | 491 | key request refused (`key_denied`) |
| kas, rotate-on-revoke, TTL 30 s | 0.014 [0.006, 0.023] | 0.9 [0.7, 1.1] | 47.5 [36.3, 58.8] | 0.86 [0.51, 1.20] | 491 | `key_denied` |
| abe | 0.206 [0.188, 0.224] | 2.8 [2.5, 3.1] | 270 [252, 288] | 201 [186, 215] | 11 350 | user key not re-issued; key requests refused (`key_denied`) |
| **kas, cached key, TTL 15 s** | **5.02 [5.01, 5.04]** | **50.9 [50.7, 51.1]** | n/a (no new key state) | 0 | 0 | `key_denied` once the cache expires |
| **kas, cached key, TTL 30 s** | **19.88 [19.85, 19.91]** | **199.4 [199.0, 199.8]** | n/a | 0 | 0 | `key_denied` at the next epoch |

⁴ From the registry's `revoked` event to the revoked subscriber's last accepted message.
⁵ From `revoked` until every remaining member holds the new key state.

*Figures: `plots/e1_exposure_s.png`, `plots/e1_exposure_msgs.png`, `plots/e1_revocation_complete_ms.png`.*

**Observations.**

1. **The cached-key effect of KAS is the dominant result of E1, and it repeats almost exactly.**
   * Without rotation on revocation, the revoked subscriber keeps decrypting until its cached epoch key expires:
     * TTL 15 s: the key fetched at ≈ 30 s expires at ≈ 45 s, giving 5.0 s and 51 messages.
     * TTL 30 s: the key lasts until the epoch ends at 60 s, giving 19.9 s and 199 messages.
   * Across 10 repetitions the exposure varied by less than ±0.04 s, so it follows directly from the configuration: **worst-case exposure is bounded by min(TTL, rotation period)**.
   * Halving the TTL cuts the exposure fourfold in this scenario. It costs ≈ 30 % more KAS CPU (1.54 % vs 1.18 % of a core), because keys are re-requested more often.
2. **When the key service reacts to the revocation (GK, KAS with rotation, CP-ABE), exposure is set by the time to complete the revocation.**
   * Exposure ≈ publish rate × time to complete the revocation:
     * GK: 55 ms × 10 Hz ≈ 0.55 messages (measured 0.6).
     * KAS: 39–48 ms ≈ 0.4–0.5 (measured 0.6–0.9).
     * CP-ABE: 270 ms ≈ 2.7 (measured 2.8).
   * The messages exposed are those published under the old key before the new key state existed. They are not a failure of the mechanism.
3. **Revocation cost**
   * **KAS with rotation on revoke** is the cheapest: one new epoch key and 491 B of control traffic. The remaining members fetch the new key on demand.
   * **GK** must re-wrap the new epoch key for all N − 1 remaining members (2.3 KB, 3.6 ms of crypto).
   * **CP-ABE** is the most expensive: ≈ 5× GK's revocation time and ≈ 5× its control bytes.
     * CP-ABE has no native revocation, so the epoch attribute (`MV<n>`) is advanced, the N − 1 remaining members receive new user keys, and a new encapsulation is published.
     * The microbenchmark shows this grows linearly with the group: 134 ms / 647 ms / 1.71 s of key generation for N = 5 / 20 / 50, ≈ 34 ms per remaining member.
4. **The other subscribers were unaffected by the revocation:** median latency in E1 is 19.2–21.0 ms and P95 38.1–38.9 ms for every mode, the same as E0 at N = 5.

---

## 4. S — Security validation

Each S run (N = 5, 60 s) adds a passive broker-view recorder and an active rogue client (data network only, with a CA-issued certificate but no authorization), plus an unauthorized subscriber. A canary string is embedded in every telemetry payload.

**Table 6 – Security test results (10 runs per approach).**

| Test | What is checked | gk | kas | abe | tls_only (control) |
|---|---|---|---|---|---|
| S1a broker capture | canary absent from everything visible on the broker | 10/10 | 10/10 | 10/10 | canary found in 10/10 |
| S1b `mosquitto.db` | canary absent from the broker's persisted queue (parked session) | 10/10 | 10/10 | 10/10 | canary found in 10/10 |
| S2 unauthorized subscriber | never accepts a message, and is refused the way its approach refuses | 10/10 | 10/10 | 10/10 | n/a |
| S3 ciphertext bit-flip | rejected, `bad_signature` | 10/10 | 10/10 | 10/10 | n/a |
| S3 signature bit-flip | rejected, `bad_signature` | 10/10 | 10/10 | 10/10 | n/a |
| S3 sequence modified | rejected, `bad_signature` | 10/10 | 10/10 | 10/10 | n/a |
| S3 kid modified | rejected, `bad_signature` | 10/10 | 10/10 | 10/10 | n/a |
| S3 re-signed by rogue | rejected, `unknown_publisher` | 10/10 | 10/10 | 10/10 | n/a |
| S3 forged as publisher | rejected, `bad_signature` | 10/10 | 10/10 | 10/10 | n/a |
| S3 moved to another topic | rejected, `replay` | 10/10 | 10/10 | 10/10 | n/a |
| S3 replay | rejected, `replay` | 10/10 | 10/10 | 10/10 | n/a |
| S3 key message as telemetry (ABE only) | rejected | — | — | 10/10 | n/a |
| S3 no extra acceptances | no duplicate or unknown msg_id accepted | 10/10 | 10/10 | 10/10 | n/a |

* **Every protected approach passed every test in every repetition:** 400 test outcomes (13 tests for GK and KAS, 14 for CP-ABE, × 10 runs), 0 failures. Each S3 injection was rejected by all 5 pool members with the expected reason.
* **The plaintext baseline exposed all 600 published payloads** to the broker, in its forwarded traffic and in its on-disk queue, in all 10 runs. This positive control shows that S1 can detect a leak. It also demonstrates the motivating problem: mTLS alone does not protect payloads from the broker.
* **The three approaches give the same integrity and authenticity guarantees,** because they share the signed envelope. In this design, key management affects confidentiality and access control only.

---

## 5. Crypto microbenchmark (isolated, 1 CPU)

**Table 7 – Microbenchmark (`results_Luis_version/summary/m/bench_summary.csv`).**

| Operation | Approach | N | Median | P95 | Throughput |
|---|---|---|---|---|---|
| Full protect + unprotect pipeline | tls_only | — | 5.2 µs | 10.1 µs | 190 800 msg/s |
| | gk | — | 497 µs | 1 094 µs | 2 012 msg/s |
| | kas | — | 469 µs | 560 µs | 2 132 msg/s |
| | abe | — | 454 µs | 518 µs | 2 201 msg/s |
| GK rotation (DEK + N wraps) | gk | 5 / 20 / 50 | 0.43 / 1.78 / 4.50 ms | 0.52 / 1.84 / 5.30 ms | — |
| KAS wrap (per granted request) | kas | 1 | 87.8 µs | 158 µs | 11 390 /s |
| CP-ABE encapsulation | abe | — | 29.8 ms | 31.9 ms | 33.5 /s |
| CP-ABE decapsulation | abe | — | 25.9 ms | 28.9 ms | 38.5 /s |
| CP-ABE user-key generation | abe | — | 33.4 ms | 36.6 ms | 29.9 /s |
| CP-ABE revocation ((N − 1) user keys) | abe | 5 / 20 / 50 | 134 / 647 / 1 714 ms | 137 / 660 / 1 718 ms | — |

* **The payload pipeline is the same for all three approaches** (≈ 2 000–2 200 msg/s per core). Its rows therefore say nothing about key management, as intended. GK's higher P95 there is benchmark noise: the code path is identical.
* **Per key operation, CP-ABE is two to three orders of magnitude more expensive than the symmetric schemes:**
  * encapsulation 29.8 ms vs 0.09 ms for one KAS wrap
  * 4.5 ms for a full GK rotation at N = 50
* **CP-ABE amortises this differently:** one encapsulation per rotation regardless of N, against N wraps for GK.

---

## 6. Discussion — trade-offs between the approaches

**Table 8 – Summary of the comparison (N = 5 unless stated).**

| Criterion | Group Key | KAS | CP-ABE |
|---|---|---|---|
| Steady-state latency | = (shared pipeline) | = | = |
| Latency after rotation (P95) | **38 ms** (no visible effect) | 42 ms | 116 ms (843 ms at N = 20) |
| Time to distribute a new key | **11 ms** | 97 ms | 242 ms |
| Data-owner / server cost per rotation | grows with N (≈ 90 µs per member) | per-request, queues with N | **constant** (one encapsulation) |
| Control bytes per rotation | **2.4 KB** (∝ N) | 2.4 KB (∝ N) | 8.1 KB (∝ N, ≈ 1.6 KB per member) |
| Revocation exposure | **≈ 0.01 s, ≤ 1 msg** | ≈ 0.01 s with rotate-on-revoke; **5–20 s, 51–199 msgs with cached keys** | 0.21 s, ≈ 3 msgs |
| Revocation cost | 55 ms, 2.3 KB | **39–48 ms, 0.5 KB** (with rotation) | 270 ms, 11.4 KB, ∝ N user keys |
| Access-control expressiveness | group membership only | per-request policy | attribute policies |

* **Group Key** is the best performer on every measured metric at the group sizes studied. Its weakness, rekey cost that grows linearly with N, is visible but still small here (4.5 ms of server CPU at N = 50). It would dominate only for much larger groups or very frequent rotation.
* **KAS** behaves like GK in steady state. Its defining property is the **revocation–cost trade-off set by caching**:
  * With rotation on revocation it gives the fastest and cheapest revocation of all approaches.
  * Without it, a revoked subscriber keeps reading for up to min(TTL, rotation period).
  * The TTL is a direct knob between exposure and key-service load.
  * Its pull model concentrates N requests at each epoch change, which shows up as distribution lag and request queueing as N grows.
* **CP-ABE** delivers what it promises: rotation without per-member key redistribution, so the data owner's cost is independent of N, and fine-grained attribute policies. It pays with the most expensive cryptography, the slowest key distribution (cost moved to every subscriber), the most control bytes, and the hardest revocation: re-issuing user keys, with cost and exposure that grow with N.

These outcomes match the qualitative expectations set out in the project design for all three approaches, and the measurements quantify them.

---

## 7. Threats to validity and limitations

* **Single host.** All components share one laptop CPU (a hybrid of performance and efficiency cores, no core pinning), inside a WSL2 VM under Docker Desktop.
  * Absolute values include virtualisation and scheduling noise.
  * Interleaving approaches within each repetition spreads slow drift evenly, but cannot remove it.
* **Localhost networking.** There is no WAN latency or loss, so absolute latencies are lower bounds for a real deployment. The comparison between approaches is the meaningful result.
* **Subscriber emulation.** N logical subscribers share one single-threaded process limited to 1 CPU. Per-subscriber work (CP-ABE decapsulation in particular) is serialised and, at N = 50, the emulator is CPU-saturated (§2.5).
* **Python implementation.** The absolute cryptographic costs are not optimised (pycose, cryptography, charm-crypto on MNT224). The relative costs are the object of study.
* **Fixed workload.** The workload is held constant: one publisher, one topic, 10 Hz, 256 B payload, a 30 s rotation period. E1 revokes one subscriber at one epoch phase (40.05 s) with N = 5.
  * KAS cached-key exposure depends on the revocation phase relative to the key fetch. The measured values are the configured instances of the analytic bound min(TTL, period).
  * E1 revocation costs at larger N come from the microbenchmark only.
* **Repetitions.** There are 10 per configuration. Most CIs are narrow; the widest are CP-ABE post-rotation latency at N = 20 (median 31–195 ms) and KAS post-rotation P95 at N = 50 (534–1 280 ms).
* **Scope.** Late joining and historical access (E2), metadata/topic privacy, denial of service and transport variants are out of scope.

---

## 8. Reproducibility

* **Code:**
  * git commit `03e44bf` ("Containers get 30 seconds headstart") on `main`
  * image `ztt-app:latest` `sha256:3254330f1079…`
  * Mosquitto `sha256:fa12172a…`
* **Matrix command:** `python controller/run_matrix.py --experiments E0 E1 S --reps 10` (prefix `m`).
* **Re-analysis:** `python analysis/analyze.py --results results_Luis_version --prefix m`.
* **Raw logs:** the JSONL event logs and broker captures (2.94 GB) are not in git. They are archived in `raw_logs_Luis_version.zip` (301 MB, CRC-verified), shared outside the repository. Unzip it in the repository root to restore them in place.
* **Per-run data:** `results_Luis_version/<run_id>/` contains:
  * one JSONL event log per process
  * `resources.jsonl` (1 Hz `docker stats`)
  * `metadata.json` (host, Docker VM, image ids, full configuration, t0)
  * `result.json` (exit codes)
  * for S runs, `security.csv` and the broker-view capture
* **Pilot:** a 14-run check pilot (`pilot2-*`, 1 repetition) with the final code was run before the matrix and is kept in the same folder. It is **not** part of the reported statistics.
