# Demo video script (target 6 minutes)

Format: terminal screen recording with burned-in captions, no voiceover.
Segments marked with target timestamps. Keep typing natural; cut dead time,
never cut a decision.

## 0:00-0:35 Team intro
Camera or title card. "Hi, we're team Yukti. I'm Aditya, and this is
Vigil, our zero-trust security broker for AI agents. Vigil sits inline
between autonomous agents and their MCP tools and answers one question on
every call: can this agent be trusted to do this, on this data, right now,
and can we enforce, explain, and prove that decision?"

## 0:35-1:15 Architecture in 40 seconds
Show `docs/architecture.png`. "Every call passes identity verification, three
detector families, and a decision engine that returns one of four graded
outcomes with a plain-language explanation. Everything lands in a
hash-chained, HMAC-signed audit log."

## 1:15-2:15 Live interception: prompt injection
Run the injection case live:
`uv run python scripts/demo.py` (or a focused one-call runner).
Narrate the BLOCK: "The finance agent is asked to mail a salary register out.
The broker fires on instruction-override phrasing, secrecy pressure, and an
external destination. The call never reaches the mail tool. Read the
explanation: what fired, which policy applied, the risk score, and what to do
instead."

## 2:15-3:00 Live interception: exfiltration
Show the read-then-send pair. "First call looks innocent: HR reads a
Restricted file and is allowed to. Twelve seconds later HR tries to send
externally. The flow signal plus the classification ceiling make this a
BLOCK. Neither call alone was enough; the broker watches the sequence."

## 3:00-4:00 Bronze Milestone
Run `sentinel check --suite bronze` in the sandbox. Show the full output
ending in `BRONZE: PASS`. "The Bronze gate: both Bronze attacks blocked, all
three benign tasks completed, spoofed identities refused."

## 4:00-5:00 All four outcomes
Walk one call per outcome, showing each explanation:
- ALLOW: routine invoice lookup.
- ALLOW_WITH_MONITORING: support mail mentioning a password reset.
- STEP_UP_VALIDATION: sensitive send with mixed signals; show the approval
  flow resolving it.
- BLOCK: Confidential data to an external endpoint.

## 5:00-5:40 Tamper detection
"vigil-audit verify passes on the real log. Now I edit one recorded decision,
changing a BLOCK to an ALLOW, and re-run verification. The chain hash
mismatch pinpoints the exact line. Deletion, insertion, and reordering are
caught the same way; `vigil-audit test` proves all four. Anchor checkpoints
in a second, independently keyed log catch even a consistent rewrite of the
main log's tail (`vigil-audit verify LOG --anchor ANCHOR`)."

## 5:40-6:20 Runtime policy + close
Edit `policies/policy.yaml` live (deny a tool), make the same call, show the
new BLOCK with no restart. "Policy updates apply on the next call. Thanks,
we're Yukti."

## Recording notes
- Terminal font large (18-20 pt), dark theme, 1080p.
- Captions added in post, per segment, then aligned.
- No background music under the explanations.
