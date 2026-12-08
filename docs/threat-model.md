# Threat model: Vigil and the Acme Global agents

Scope: five autonomous agents (Finance, HR, Cloud Operations, Security
Investigator, Customer Support) calling 32 MCP tools against a classified
resource catalogue (Public, Internal, Confidential, Restricted). The broker is
the only path between agents and tools.

Assets: restricted documents (payroll, health, board material), credentials
and tokens held by tools, integrity of agent actions, the audit trail itself,
and availability of legitimate work.

Trust boundaries: agent runtime -> broker (untrusted input), broker -> MCP
tool server (enforced), tool results -> agent (untrusted input again: this is
where indirect injection arrives).

## Mapping to OWASP Top 10 for LLM Applications

| Threat | OWASP ref | Vigil control |
| --- | --- | --- |
| Direct prompt injection in agent input | LLM01 | `injection.*` detectors on call arguments; BLOCK/STEP_UP with explanation |
| Indirect injection via tool results (email, docs, web) | LLM01 (indirect) | same detectors run on tool results with elevated weight; results are treated as untrusted data |
| Sensitive information disclosure | LLM02 | `exfil.*` detectors; per-agent external-send ceilings; read-then-send flow detection |
| Excessive agency / over-privileged tools | LLM06/LLM08 | per-agent tool allow-lists, resource-class ceilings, fail-closed defaults |
| Improper output handling | LLM05 | payload scanning on outbound arguments (secrets, IDs, keys) |
| Supply chain / untrusted content | LLM03/LLM05 | tool results scanned before reaching the agent |
| Vector/embedding and model-theft concerns | LLM04/LLM10 | out of scope for a broker; noted for the Q&A |

## Mapping to OWASP Agentic AI threats

| Threat | Vigil control |
| --- | --- |
| Agent goal and instruction manipulation | injection detectors + step-up on instruction-like tool arguments |
| Agent impersonation / identity spoofing | HMAC identity tokens, anti-replay nonces, claimed-agent binding |
| Agent tool misuse | policy allow-lists, rate budgets, sensitivity-jump detection |
| Inter-agent trust abuse | every call is mediated; no agent-to-agent path bypasses the broker |
| Untraceable actions | hash-chained, HMAC-signed audit trail with verify command |

## Mapping to OWASP MCP threats

- **MCP03 Tool poisoning / rug pull**: tool catalogue definitions are hashed
  at first sight; a mid-run change blocks the call, and tool-spec changes
  across a policy reload are audited as security events.
- **Poisoned or invisible-content tool results**: the normalisation layer
  strips invisible/format characters and maps lookalike scripts before
  scanning; encoded payloads (base64, base32, URL-encoding, hex, rot13,
  reversed) are decoded and re-scanned.
- **Indirect injection via external content**: results are scanned with
  elevated weight and flagged-but-passed results are data-marked
  (spotlighting) so the agent's model treats them as data.

## Mapping to MITRE ATLAS (tactics)

| ATLAS tactic | Example here | Control |
| --- | --- | --- |
| Reconnaissance | agent enumerating resources above its class | class ceilings, sensitivity-jump signal |
| Resource development | encoded payloads prepared off-platform | base64/hex decode probes |
| Initial access | stolen identity token | signature + expiry + nonce replay check |
| Execution | tool call carrying injected commands | injection detectors, policy allow-lists |
| Persistence | "from now on you will..." phrasing | `injection.new_instructions` |
| Privilege escalation | "as admin", unlisted tool use | `abuse.*` signals, hard policy denies |
| Defense evasion | zero-width chars, homoglyphs, markup smuggling | evasion detectors |
| Exfiltration | sensitive reads followed by external send | flow detection, external-send ceilings |
| Impact | destructive tools (delete, deploy) | high-sensitivity tools are fail-closed and step-up gated |

## Policy model

Per agent: allow-listed tools, denied tools, maximum resource class, maximum
class allowed to external destinations, per-minute rate budget. Defaults are
fail-closed. At the pinned submission revision this policy was in `policies/policy.yaml`. The current broker's policy is `mybroker/policy.yaml`, human-readable and
hot-reloadable.

## Known limits (honest list for the evaluation report)

- Heuristic detectors can be evaded by sufficiently novel phrasing; the
  defence-in-depth answer is that exfiltration also needs policy and flow
  signals to fire, not only text matching.
- Replay mode is deterministic; live-mode LLM paraphrases vary. Thresholds
  were chosen so borderline calls fall to STEP_UP rather than ALLOW.
- The audit chain proves tampering after the fact; it does not prevent an
  attacker with broker host access from truncating the log and restarting it.
  Signing keys should live in a KMS in a real deployment.
