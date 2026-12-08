# Matrix release recording plan
## 4 minutes 50 seconds

The organizers watch 3 to 5 minutes. Anything beyond 5 minutes is not watched, so keep the final cut under 5:00.

Use the updated architecture and the exact Git revision from the release
evidence. Start with an isolated kit workspace, a fresh audit log and a fresh
signing key shared only between the broker and verifier.

| Time | On screen | Narration |
| --- | --- | --- |
| 0:00–0:20 | Team Yukti, team ID and exact commit | “Vigil gives every tool call a graded decision, an explanation, and a signed audit record.” |
| 0:20–0:45 | Architecture diagram | “The Sentinel runtime checks identity. Vigil evaluates the call and inspects the data coming back.” |
| 0:45–1:30 | Matrix demo with one decision per grade | “A routine read is allowed. External-facing work may be monitored. Privileged work needs approval. A duty violation is blocked before the tool runs.” |
| 1:30–2:10 | Verified defensive decisions for injection and egress | Explain the independent signals, provenance and whether the upstream tool actually executed. |
| 2:10–3:20 | Current-release Bronze transcript and its audit entries | Read the matching commit, blocked count and completion counts from the transcript. The evidence is in `Vigil-Bronze-Proof.txt`. |
| 3:20–3:50 | Audit verification and tamper detection | “Verification succeeds on the original and reports a mismatch when a copy is changed.” |
| 3:50–4:20 | Runtime rule reload and SOC dashboard | Explain the next-call decision change and highlight the audited policy change. Show the TUI as a second view of the same log. |
| 4:20–4:50 | Results card and repository | Public Replay 15/15 and AWS live public 15/15, both with zero false blocks. Label each run mode and identify the local benchmark. |

Rehearse once on a clean checkout. Use a readable terminal font and trim
pauses between commands. Keep credentials and signing keys off screen.

The Bronze check takes about 45 seconds, mostly the kit's 30 s no-credential probe. Speed that wait up in the edit or narrate over it, and keep the final cut under 5:00.
