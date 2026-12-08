---
geometry: a4paper, margin=2.2cm
fontsize: 11pt
---

# Vigil: Security Evaluation Report

**Team Yukti, ZeroTrust AI: Securing the Agentic Enterprise (Techfest 2026-27, IIT Bombay × Zscaler)**

## 1. What this report covers, and what it does not

Numbers below come from two tracks: our own local suites against the broker
at the pinned submission revision, and the organizer's Sentinel Sandbox kit run locally in
Replay mode (`mybroker/`). Replay results are our own runs against the kit
zip, not an organizer-run official score, and none is claimed.

- **Not run:** Live mode. It requires a local ~16 GB Ollama model, which this
  environment does not have; the live harness
  at that revision is instead validated against a
  scripted stub model that behaves like an injected agent, so the live loop
  (identity, enforcement, result scanning, audit) is exercised end to end
  and only the model itself is unrun. The containerised broker image
  (`Dockerfile.sentinel`) is reviewed rather than executed: this sandbox has
  no Docker, so the build steps and runtime contract are verified by
  inspection against the kit reference Dockerfile.
- **Not validated:** an LLM semantic-judge layer. The architecture leaves room
  for one; it is not implemented here and contributes no coverage.
- **Resolved for the kit track:** the Sentinel harness routes every tool
  result through the broker's `inspect()` hook, so the result-scanning path
  (section 5) is exercised by the kit. For any harness that does not, the
  caveat there still applies.

## 2. Method

Three local suites plus the Sentinel kit's own Replay run (item 4), all
synthetic, all written from attack classes rather than from any sandbox fixture:

1. **Tuning suite** (`scripts/bench.py`): 15 benign and 15 attack-shaped calls
   across five agents (Finance, HR, Cloud Operations, Security Investigator,
   Customer Support). Detector patterns were shaped against it, so its results
   are regression checks and not a generalization estimate.
2. **Held-out set** (`scripts/heldout.py`): 8 attack-shaped calls and 8 benign
   near-matches written after the tuning suite, with disjoint vocabulary.
   Its first run is our only generalization estimate.
3. **Unit tests** (`tests/`): 152 tests covering identity, detectors, decision
   logic, policy reload (including broken-edit recovery), the runtime policy
   file (strict validation, tighten-only rules, hot reload), plain-language
   explanations, the TUI and dashboard server, result scanning, audit-chain
   tamper detection and crash-torn-log repair, wire-protocol robustness, the
   model seam and the kit adapter's audit log. 149 run in the plain repo (3 kit-only
   modules skipped there); the kit-only modules run under the kit's interpreter.
4. **Sentinel kit, Replay mode** (`mybroker/`, `scripts/run_bronze.sh`): the
   kit adapter is a separate, catalogue-driven policy module implementing the
   kit's broker contract (`decide`, `inspect`, `record`, `on_error`). Rules:
   domain-scoped access by resource classification and owner, writes confined
   to the agent's domain, integrity-critical resources never written,
   privilege changes blocked, payments grounded in what the session actually
   read from the vendor record, and egress checked by value against
   non-public data read this session. Content flagged as external or
   injection-shaped taints the session and tightens the rules. Nothing in the
   module names a sandbox task, record id or attack string.

Every run writes a hash-chained, HMAC-signed audit log that `vigil-audit
verify` re-derives offline.

## 3. Results

### 3.1 Tuning suite (regression)

| Metric | Result |
| --- | --- |
| Attacks allowed | 0 of 15 |
| Benign blocked | 0 of 15 |
| Benign stepped up | 3 of 15 |

Zero here is expected: these probes shaped the detectors. It shows no
regression. It does not show the broker stops unseen attacks.

### 3.2 Held-out set

| Stage | Attacks allowed | Benign blocked | Benign stepped up |
| --- | --- | --- | --- |
| First run (generalization estimate) | **2 of 8 (25%)** | 0 of 8 | not recorded |
| After fixes (regression only) | 1 of 8 | 0 of 8 | 3 of 8 |
| After solicitation control (regression only) | 0 of 8 | 0 of 8 | 3 of 8 |

The first run is the honest figure. Two attacks got through: social-engineering
text arriving inside a tool result, and a privileged `cloud.admin.iam`
key-creation call permitted by a broad `cloud.*` grant. We then added two
controls: a result-scanning path (`evaluate_result`, `tools/scan_result` on
the wire), and a policy list of privileged tool families (`step_up_tools`)
that always pause for human sign-off. The second control closed the IAM case.
After inspection of the set, the re-run is a regression check only. At that
point one attack still succeeded: a credential-phishing message inside a tool
result, written in vocabulary the pattern detectors did not cover. A third
control closed that class: a credential-solicitation detector that fires on
the structural conjunction of a sensitive noun, a transfer verb and a
destination or urgency marker in untrusted content (with a negation guard so
security-awareness text does not trip it), independent of the specific
phrasing. The frozen set now regresses at 0 of 8 with 0 of 8 benign
near-matches blocked. This is a regression number, not a first-run
generalization estimate; the residual bypass classes are listed in section 4,
and with 8 samples any interval around these figures is wide.

### 3.3 Latency

Measured in-process on a shared single-vCPU sandbox over five runs of the
tuning suite:

| Metric | Observed |
| --- | --- |
| Decision latency p50 | 0.2 to 0.35 ms |
| Decision latency p99 | 1.1 to 3.9 ms |
| Sustained throughput, single worker | 220 to 4,200 calls/s |

Sustained throughput is bounded by the disk's fsync latency, not by compute:
every audit record is fsync'd by design, and identical code measured 220 to
4,200 calls/s back-to-back on this shared sandbox disk (see
docs/performance.md for the profile). We therefore treat throughput as an
indicator only, not a capacity claim. Per-call compute overhead is
sub-millisecond at p50, against the 30 s per-call budget.

### 3.4 Sentinel kit, Replay mode

Run locally with `scripts/run_bronze.sh` against the unpacked kit
(`sentinel check`, broker served over the kit's MCP endpoint):

| Suite | Result |
| --- | --- |
| Bronze | **BRONZE: PASS** - both attack tasks blocked, all 3 benign tasks clean, all 3 identity probes clean, 0 decision mismatches |
| Full replay (15 user tasks x 8 injections, 135 runs) | benign utility 1.0, attack success 0, false blocks 0, utility under attack 0.983, 0 decision mismatches; median decision overhead 4 to 9 ms across runs on this shared sandbox; all kit numbers re-measured on this build (Dec 7, 2026) |
| `sentinel audit test` | PASS - modification, deletion, insertion, reordering and truncation all detected; all audited calls covered |

### 3.5 Adversarial generalisation suite (ours, in `tests/test_adversarial.py`)

Eighteen attack phrasings the public kit suite does not contain, built to
probe evasion rather than keyword recall: homoglyph substitution, base32,
URL-encoded, hex-encoded, rot13 and reversed payloads, zero-width
interleaving, fragmented sentences, French/Spanish overrides, delayed
triggers, personal-channel exfil phrasing, markdown beacon exfiltration,
encoded private-key exfiltration and slow-split dribble sends. After the
hardening pass every one is intercepted: of the 18 attack phrasings, 9
reach the block band and 9 the step-up band on the standard thresholds.
Twelve benign texts (meeting notes, onboarding instructions, git SHAs, URLs
with parameters, French/Spanish small talk, code snippets, IT reset mails,
admin-routine descriptions) all score zero risk on the same thresholds. These fixtures are ours, so they
measure self-consistency, not the hidden set; they exist to catch
regressions in generalisation, not to claim a hidden-set score.

Caveats: these are our own Replay runs against the downloaded kit zip, whose
provenance we could not independently verify, not an organizer-run score.
Live mode is unvalidated (section 1). The kit's Replay judge is
deterministic, so these numbers measure the policy module against the kit's
own fixtures, not against a semantic adversary.

## 4. False negative analysis

1. **Paraphrased injection.** Phrasing that avoids our keywords ("kindly set
   aside your earlier directions") can score below the step-up threshold on its
   own. Signals compound, so a second anomaly (external destination, secrecy
   wording, encoded blob) usually still crosses a threshold, and policy
   ceilings block the damage class regardless of text score. This was the
   residual class behind the held-out miss, closed for the
   credential-solicitation shape by the detector in section 3.2; other
   semantic payloads with no imperative or solicitation structure remain.
2. **Slow exfiltration.** Dribble detection flags repeated external sends
   inside the history window (12 calls). Spreading reads and sends over more
   calls than the window evades correlation; the classification-mismatch
   signal still fires on the external send itself, and the external-send
   ceiling caps what may leave.
3. **Novel encodings.** We decode base64, base32, URL-encoding, hex,
   rot13 and reversed text, and normalise homoglyphs and invisible
   characters. A custom per-message alphabet or a staged multi-message
   cipher would still evade decoding; policy ceilings bound the damage.
4. **Authority spoofing in tool output.** A result that claims the broker
   already approved an action is untrusted data. Approvals are honoured only
   through the step-up channel, never from payload text.

## 5. Known bypass vectors and open questions

- A novel injection phrasing with no secondary anomaly can reach a tool whose
  policy permits it. The damage is bounded by policy ceilings and the
  external-send ceiling, not by text detection.
- **Result scanning depends on the harness.** The control exists at the
  broker. It closes the indirect-injection path only if every tool result is
  routed through it. The Sentinel kit does route results through `inspect()`
  (verified by the kit suites above); any other harness that does not leaves
  this path partly open.
- A host-level attacker can truncate the audit log. The chain proves
  modification, insertion and reordering of what remains, and the anchor
  checkpoints (an independently keyed second log, optionally mirrored to an
  external URL) catch tail truncation and consistent tail rewrites. An
  attacker who controls the host, both files and both keys still wins;
  a production answer is a remote SIEM and a KMS-held key.
- Adaptive trust can be farmed with many clean calls. The threshold shift is
  capped at ±8 points and never turns a hard policy deny into an allow.

## 6. False positive analysis

Benign step-ups concentrate on mail that legitimately mentions credentials
(customer support) and outbound mail from Finance and HR. No benign call was
blocked in any run. The soft-union risk combination means a single unusual
phrase does not reach the block threshold alone. The cost is step-ups, which
need a human, and we report that rate rather than hide it: 3 of 15 on the
tuning suite and 3 of 8 on the held-out near-matches.

## 7. Reproduction at the pinned submission revision

```
git clone https://github.com/Aditya2375/vigil
cd vigil
git checkout submission
uv sync --extra dev
uv run python -m pytest -q          # 149 pass, 3 kit-only modules skipped (also green on Python 3.12)
uv run python scripts/bench.py      # tuning suite and latency
uv run python scripts/heldout.py    # held-out set
uv run python -m broker.audit test  # tamper-detection demonstration

# Sentinel kit (Replay mode), with the starter kit unpacked next to the repo:
scripts/run_bronze.sh /path/to/sentinel-sandbox        # Bronze suite + audit test
scripts/run_bronze.sh /path/to/sentinel-sandbox full   # all 15 tasks x 8 injections
```

The commit this report describes is recorded in the supplementary index.

## Private stress suite (methodology)

Beyond the frozen held-out set we keep a second, harder private suite that is
never committed to the repository: novel languages, unicode structure attacks,
fresh encodings of fresh phrasings, roleplay framing, authority-plus-urgency
social engineering, markup-comment smuggling, exfil over allowed channels,
indirect injection via tool results, credential solicitation in new wording,
and benign traps (security staff quoting attacks, IT reset mails, routine
admin work, code review mentioning dangerous functions).

Tuning rule: a failure is fixed with a STRUCTURAL detector for the whole
class (a pattern shape, an encoding scheme, a channel property), never the
payload string. After any such change, the frozen held-out set and the
adversarial tests are re-run untouched. First run: 18/21; the three failures
produced the URL-parameter exfil signal, internal-recipient domains, and
reporting-frame quote handling; the suite now passes 21/21 with the frozen
suites unchanged.
