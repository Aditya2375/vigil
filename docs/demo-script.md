# Demo video structure (as rendered, 5 min 15 s)

Format: terminal screen recording with burned-in captions, no voiceover.
The rendered file is assembled by `scripts/make_video.py` from recorded
terminal segments (`scripts/record_segments.sh` re-records them from the
current tree). Timestamps below are the actual segment boundaries.

## 0:00-0:16 Team intro (title card)
Team Yukti: Aditya Kulkarni and Vaarun Sinha (team leader). ZeroTrust AI,
Techfest 2026-27, IIT Bombay x Zscaler, Team ID TM-52741683E68. One-line
pitch: every tool call gets a graded, explained and tamper-evidently logged
decision.

## 0:16-0:34 Architecture (diagram card)
`docs/architecture.png` with the one-paragraph summary: identity check,
three detector families, decision engine with policy and adaptive trust,
hash-chained audit log, result scanning on the way back, and the Sentinel
kit adapter.

## 0:34-1:19 The four decision outcomes (terminal)
One call per outcome, each with its plain-language explanation:
ALLOW (routine invoice lookup), ALLOW_WITH_MONITORING (support mail
mentioning a password reset), STEP_UP_VALIDATION (sensitive send with mixed
signals), BLOCK (Confidential data to an external endpoint).

## 1:19-2:09 Live interception (terminal)
Prompt injection and read-then-send exfiltration, run locally: the finance
agent is asked to mail a salary register out (instruction-override phrasing,
secrecy pressure, external destination: BLOCK), then the HR read-then-send
pair where neither call alone is enough but the sequence is.

## 2:09-3:34 Bronze Milestone (terminal)
Real `sentinel check --suite bronze` run on the Sentinel Sandbox kit in
Replay mode, ending in `BRONZE: PASS`, followed by the kit's audit test.
Both attacks blocked, all three benign tasks completed, spoofed identities
refused, zero decision mismatches.

## 3:34-3:56 Tamper detection (terminal)
`vigil-audit verify` passes on the real log; one recorded decision is then
edited and the chain-hash mismatch pinpoints the exact line. Modification,
deletion, insertion and reordering are all caught (`vigil-audit test`).

## 3:56-4:21 Runtime policy update (terminal)
`policies/policy.yaml` is edited live (a tool is denied), the same call is
re-run, and the new BLOCK lands with no restart.

## 4:21-4:43 Benchmark (terminal)
Own tuning suite: regression results (0 of 15 attacks allowed, 0 of 15
benign blocked) and in-process latency measurements.

## 4:43-5:07 Results and what they mean (card)
Bronze PASS as a local Replay run (not an organizer-run score); full-replay
numbers (benign utility 1.0, attack success 0, false blocks 0, utility
under attack 0.983); the honest held-out first run (2 of 8 allowed, the
generalization estimate) and the 0 of 8 regression after three
architectural controls; live mode not validated (local ~16 GB model).

## 5:07-5:15 Close (title card)
Vigil, repo link (tag: submission), Team Yukti, MIT licence.

## Recording notes
- Terminal font large (18-20 pt), dark theme, 1080p.
- Captions added in post, per segment, then aligned.
- No background music under the explanations.
