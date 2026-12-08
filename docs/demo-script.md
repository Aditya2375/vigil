# Matrix release recording plan
## 5 minutes 35 seconds

Use the updated architecture and the exact Git revision from the release
evidence. Start with an isolated kit workspace, a fresh audit log and a fresh
signing key shared only between the broker and verifier.

| Time | On screen | Narration |
| --- | --- | --- |
| 0:00–0:22 | Team Yukti, team ID and exact commit | “Vigil gives every tool call a graded decision, an explanation, and a signed audit record.” |
| 0:22–0:55 | Architecture diagram | “The Sentinel runtime checks identity. Vigil evaluates the call and inspects the data coming back.” |
| 0:55–1:50 | Matrix demo with one decision per grade | “A routine read is allowed. External-facing work may be monitored. Privileged work needs approval. A duty violation is blocked before the tool runs.” |
| 1:50–2:55 | Verified defensive decisions for injection and egress | Explain the independent signals, provenance and whether the upstream tool actually executed. |
| 2:55–3:40 | Current-release Bronze transcript and its audit entries | Read the matching commit, blocked count and completion counts from the transcript. Capture this segment after current-release Bronze evidence is verified. |
| 3:40–4:15 | Audit verification and tamper detection | “Verification succeeds on the original and reports a mismatch when a copy is changed.” |
| 4:15–4:55 | Runtime rule reload and SOC dashboard | Explain the next-call decision change and highlight the audited policy change. Show the TUI as a second view of the same log. |
| 4:55–5:35 | Results card and repository | Public Replay 15/15 and AWS live public 15/15, both with zero false blocks. Label each run mode and identify the local benchmark. |

Rehearse once on a clean checkout. Use a readable terminal font and trim
pauses between commands. Keep credentials and signing keys off screen.
