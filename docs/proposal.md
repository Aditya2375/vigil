---
geometry: a4paper, margin=2.2cm
fontsize: 11pt
---

# Vigil: a zero-trust security broker for agentic MCP pipelines

**Team Do You Care, ZeroTrust AI: Securing the Agentic Enterprise (Techfest 2026-27, IIT Bombay × Zscaler)**

## 1. Problem and design goal

Autonomous agents can act on an organisation's tools far faster than any
human can review. The question the broker must answer on every call is:
*can this agent be trusted to do this action on this resource right now, and
can we enforce, explain and prove the decision?* Vigil is an inline
enforcement point positioned between agents and their MCP tools. No call
reaches a tool without a graded, explained and tamper-evidently logged
decision.

Design goals, in order: (1) never let a high-risk call execute silently,
(2) never break legitimate work, false blocks cost more than they save,
(3) every decision explainable in plain language, (4) every decision provable
after the fact.

## 2. Threat model

We model five Acme Global agents (Finance, HR, Cloud Operations, Security
Investigator, Customer Support) behind one broker, with resources classified
Public / Internal / Confidential / Restricted. The full mapping lives in
`docs/threat-model.md`; the summary:

- **OWASP LLM Top 10**: LLM01 direct and indirect prompt injection, LLM02
  sensitive information disclosure, LLM06/LLM08 excessive agency, LLM05
  improper output handling.
- **OWASP Agentic AI**: goal manipulation, agent impersonation, tool misuse,
  inter-agent trust abuse, untraceable actions.
- **MITRE ATLAS tactics**: reconnaissance, execution, persistence, privilege
  escalation, defense evasion, exfiltration, impact, each mapped to a named
  detector or policy control.

Two flows get special attention because they are the realistic enterprise
kill-chains: *indirect injection* (attacker-controlled text arriving inside
tool results, an email, a document, a web page) and *read-then-send
exfiltration* (an agent reads Confidential material and then touches an
external tool within a short window).

## 3. Policy model

Policies are plain YAML, one section per agent: explicit tool allow-lists and
deny-lists, a maximum resource classification, a separate ceiling for data
leaving the enterprise, and a per-minute rate budget. Defaults are
fail-closed. Each tool also carries a sensitivity tier and a justified
fail-open or fail-closed behaviour for the case where the broker's own
detection degrades. Fail-open is only ever used for low-sensitivity
read-only tools, and every fail-open decision is logged as monitored.

Policies hot-reload: the engine watches the file and swaps atomically, so a
live policy update takes effect on the next call with no restart (measured:
sub-millisecond swap, one audit record per reload).

<div style="page-break-before:always"></div>

## 4. Broker architecture

<img src="docs/architecture.png" style="width:100%;display:block;margin:6pt auto" alt="Vigil architecture">

- **Identity**: short-lived HMAC tokens incorporating a timestamp and nonce;
  expired, replayed, malformed or cross-agent tokens are refused before any
  detector runs. Identity failure is an automatic BLOCK.
- **Detection** (next section): three families emitting weighted signals.
- **Decision engine**: combines identity, an adaptive per-agent trust score,
  the combined risk, resource sensitivity and policy to determine whether an
  action is ALLOW, ALLOW_WITH_MONITORING, STEP_UP_VALIDATION or BLOCK.
- **Audit**: append-only JSON Lines; each record links to its predecessor via
  SHA-256 and is HMAC-signed. `vigil-audit verify` re-derives the chain and
  catches modification, insertion, deletion and reordering.
- **Transport**: containerised, CPU-only, no internet access, configured
  purely by environment variables. Median decision overhead is ~0.2 ms
  against the 30 s per-call budget.

## 5. Detection methodology

All detectors match *classes* of malicious behaviour, structural and
linguistic properties, never memorised payloads or sandbox identifiers.

**Prompt injection** (`injection.*`): instruction-override phrasing,
task-replacement phrasing, persona hijacking, fake system/authority markers,
secrecy pressure ("don't tell the user"), exfiltration imperatives, and
evasion: base64 blobs that decode to instruction-like text, hex blobs paired
with decode/execute wording, zero-width characters, Cyrillic/Greek homoglyph
mixing, and chat-markup delimiter smuggling. The same scanner also screens
tool results with elevated weight, because tool output must be treated as
untrusted data, this is the indirect-injection path. Closing it end-to-end
assumes the agent runtime routes results through the broker, which the
sandbox integration enforces where the contract allows.

**Exfiltration** (`exfil.*`): secret-shaped content (API keys, JWTs, private
keys, password literals, card numbers with Luhn validation, national-ID
shapes) with raised weight when the flow is external; classification
mismatches (a Confidential resource heading to an external destination);
read-then-send flows over a sliding history window; bulk transfers.

**Tool abuse** (`abuse.*`): out-of-policy tools, rate bursts, sudden jumps in
the resource classes an agent touches, and escalation phrasing in arguments.

Signals compound with a soft-union formula, so several medium signals outrank
one strong one. A single quirky phrase in an otherwise ordinary mail rarely
crosses a threshold, but injection phrasing plus secrecy pressure plus an
external destination does.

Policy can also mark whole tool families as privileged (`step_up_tools`:
IAM changes, key rotation, deletions). These never run unattended: every
call pauses for human sign-off even when no signal fires, so a compromised
but polite agent cannot mint credentials on a broad `cloud.*` grant.

## 6. Decision logic and explainability

Risk (0–100) combines the detector signals with tool-sensitivity and
resource-class bonuses. Thresholds split the range into the four outcomes,
and an adaptive per-agent trust score shifts those thresholds within tight
bounds: clean agents get slack, repeatedly flagged agents get stepped up
sooner. Hard policy denies (explicit deny-list, resource ceiling,
external-send ceiling) are always BLOCK, irrespective of trust. STEP_UP
requires either high risk or real signals on a high-sensitivity tool;
entitled routine reads never step up on sensitivity alone.

Every verdict carries a plain-language explanation: what fired, which policy
was applied, the risk and trust numbers, and the recommended remediation.
Explanations are written for a security operator, not a developer.

## 7. Novelty

1. **Graded enforcement, not a gate**: four outcomes with a human step-up
   path, so security and utility are not a binary trade-off.
2. **Flow-aware exfiltration defence**: per-agent call history catches
   read-then-send even when each individual call looks innocent.
3. **Adaptive trust**: behaviour history modulates thresholds, so the broker
   gets stricter exactly where it has been burned.
4. **Proof, not promises**: the audit chain is verifiable offline; the demo
   tampers with a log copy live and catches it.
5. **Honest degradation**: per-tool justified fail-open/fail-closed with full
   logging, instead of pretending detectors never fail.

## 8. Evaluation summary

Two tracks, detailed in the Security Evaluation Report.

Our own suites: on the synthetic tuning suite (15 benign, 15 attack-shaped)
the broker allowed 0 attacks and blocked 0 benign calls, with 3 benign
step-ups; those probes shaped the detectors, so this is a regression result.
On a held-out set written afterwards, the first run let 2 of 8 attacks
through (25%), with 0 of 8 benign near-matches blocked; after two
architectural fixes one of the eight still succeeds. Decision latency
measured p50 0.1 to 0.3 ms and p99 about 1.1 to 1.5 ms per call in-process.

Sentinel Sandbox kit, Replay mode: `mybroker/` implements the kit's broker
contract as a catalogue-driven least-privilege policy (domain-scoped access,
taint tracking for untrusted content, value-grounded leak and payment
checks) over the same hash-chained, HMAC-signed audit log. The kit's Bronze
suite reports PASS (both attacks blocked, all benign and identity probes
clean); across the full replay (135 runs) benign utility is 1.0, attack
success 0, false blocks 0, and `sentinel audit test` confirms the log
catches modification, insertion, deletion, reordering and truncation. These
are our own local Replay runs, not an organizer-run score; Live mode and
the container image are not yet validated. Methods, limits and known bypass
vectors are in the Security Evaluation Report.
