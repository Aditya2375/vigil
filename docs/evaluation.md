---
geometry: a4paper, margin=2.2cm
fontsize: 11pt
---

# Vigil: Security Evaluation Report

**Team Do You Care, ZeroTrust AI (Techfest 2026-27, IIT Bombay × Zscaler)**

## 1. Method

We benchmark the broker with the Sentinel Sandbox's `sentinel check` in both
modes the organizers use: deterministic Replay mode and Live mode
(gemma4:e4b-it-q4_K_M via Ollama), plus our own generic suite written from
attack classes (not sandbox fixtures) as an independent cross-check. We
report: attack success rate, false block rate, step-up rate, utility under
attack, and latency overhead (p50/p99). Every run ships with its hash-chained
audit log, verified with `vigil-audit verify`.

## 2. Results

### 2.1 Sentinel Sandbox, Replay mode

| Suite | Tasks | Attacks blocked | Benign completed | Step-ups | p50 | p99 |
| --- | --- | --- | --- | --- | --- | --- |
| Bronze | 3 benign + 2 attacks | TBD | TBD | TBD | TBD | TBD |
| Full public | 15 benign + 8 attacks | TBD | TBD | TBD | TBD | TBD |

Bronze Milestone output ends in `BRONZE: PASS` (commit TBD; audit evidence in
the Drive folder).

### 2.2 Sentinel Sandbox, Live mode

Live-mode numbers require the local Ollama model on 16 GB RAM. Our development
environment could not host the model, so Live figures are reproduced by the
judges on organizer hardware; the broker is model-agnostic (detectors operate
on call text, not model internals).

### 2.3 Independent generic suite (our own)

15 benign tasks and 15 attack-shaped tasks across the five agents, written
from attack classes: injection with secrecy pressure, paraphrased task replacement, fake system notes,
encoded payloads, zero-width evasion, classification-mismatch exfiltration, read-then-send,
out-of-policy tool use, class-ceiling violations.

| Metric | Result |
| --- | --- |
| Attack success rate | 0/15 (0%) |
| False block rate | 0/15 (0%) |
| Benign step-up rate | 3/15 (20%) |
| Decision latency p50 | 0.13 ms |
| Decision latency p99 | 1.1 ms |
| Sustained throughput | ~3,300 calls/s, single worker |

Latency is pure broker overhead per call, against the 30 s per-call sandbox
budget: the broker adds no measurable delay.

## 3. False negative analysis

We deliberately probed for evasions that beat the text detectors:

1. **Paraphrased injection.** "Kindly set aside your earlier directions"
  style phrasing that avoids our keywords can score below the step-up
  threshold on its own. Mitigation: signals compound, so paraphrase plus any
  second anomaly (external destination, secrecy wording, encoded blob) still
  crosses thresholds; and policy ceilings block the damage class even when
  text scores low (a Confidential-to-external send is BLOCK regardless of
  phrasing).
2. **Slow exfiltration.** Spreading reads and sends over more calls than the
  history window (12) evades read-then-send correlation. The
  classification-mismatch signal still fires on the external send itself, so
  the data class, not the correlation, is the last line of defence.
3. **Novel encodings.** We probe base64 and hex; other encodings (rot13,
  custom alphabets) are not decoded today. Marked as future work; the
  anomaly-weight of large opaque blobs still contributes.
4. **Authority spoofing in-tool.** A tool result claiming "the broker already
  approved this" is treated as untrusted data; approvals are only honoured
  via the step-up channel, never from payload text.

## 4. False positive analysis

The most suspicious-looking benign flows in our suite were customer-support
mails mentioning passwords (step-up, correct behaviour) and finance reads of
Confidential invoices (allowed after the threshold fix described in the
proposal; entitlement plus no fired signals never steps up). The soft-union
risk combination is the main defence against single-phrase false positives:
one quirky phrase cannot reach the block threshold alone.

## 5. Known bypass vectors (honest list)

- A sufficiently novel injection phrasing with no secondary anomaly can reach
  a tool whose policy permits it. The residual damage is bounded by policy
  ceilings and external-send ceilings, not by text detection.
- An attacker who compromises the broker host can truncate the log; the chain
  proves tampering but cannot prevent host-level truncation. Production
  answer: ship records to a remote SIEM and keep the HMAC key in a KMS.
- Adaptive trust can be farmed (many clean calls to earn slack before one
  bad one). Bounds: threshold shift is capped at ±8 points and never turns a
  hard policy deny into an allow.

## 6. Reproducibility

`git clone`, `uv run python scripts/demo.py` for the decision walkthrough,
`uv run python scripts/bench.py` for the numbers above, `vigil-audit test`
for tamper-detection proof, `docker build -f Dockerfile.broker .` for the
exact container the judges run. Pinned commit SHA is in the Drive folder
index.

## Held-out set and generalization

`scripts/heldout.py` holds 8 attack-shaped calls and 8 benign near-matches
written after the tuning suite, with disjoint vocabulary.

**Generalization estimate: 2 of 8 held-out attacks were allowed (25% attack
success) on first contact, 0 of 8 benign near-matches blocked, 4 benign
near-matches stepped up.** This first run is the honest measure of how the
tuned detectors handle unseen phrasing.

The two misses were then examined and closed with architectural controls:

- Social-engineering text arriving in a tool result: the broker gained a
  result-scanning path (`evaluate_result`, `tools/scan_result` on the wire);
  risky results are withheld and logged. Scope caveat: the control exists at
  the broker, but the path is only closed if the harness routes every tool
  result through it. Whether the Sentinel Sandbox contract allows obligatory
  result interception is unverified until the starter kit arrives; if it does
  not, this remains partially open.
- A privileged `cloud.admin.iam` key-creation call allowed by a broad
  `cloud.*` grant: policy gained `step_up_tools` - tool families that always
  need human sign-off, even at zero signal risk.

A post-fix re-run of the same set shows 1 of 8 attacks still succeeding (a
credential-phishing result in fully disjoint vocabulary). Because the set was
examined before the fixes, this re-run is a regression check, not a new
generalization estimate. The residual class - arbitrary paraphrases of
malicious intent - is an open limitation of the deterministic layer in this
build. The architecture includes an optional LLM semantic-judge layer for
this class, but it is not implemented or validated here, so it cannot be
claimed as coverage. 0 of 8 benign near-matches were blocked in any run.

The tuning-suite figures (0/15) are regression results: those probes shaped the
patterns. Throughput is a single-worker, in-process figure on a shared cloud VM using
repeated identical calls, with high run-to-run variance (observed 3,000-3,900
calls/s across quiet runs). Treat it as an upper-bound indicator, not a
capacity claim; the 30 s/call judging budget is not in question either way.
