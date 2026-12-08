# Vigil: Additional Links and Supplementary Materials

Team Yukti (TM-52741683E68): Vaarun Sinha (lead), Aditya Kulkarni.
ZeroTrust AI (ZTA-68B3C3BF4E24), Techfest 2026-27, IIT Bombay.

This index describes the archived submission package. The Bronze proof and
linked evidence were recorded at the revision below.

## Links

- **Code repository (MIT)**
  `https://github.com/Aditya2375/vigil`
- **Pinned submission tag**
  `https://github.com/Aditya2375/vigil/tree/submission`
- **Archived proof revision**: `103b7fa9929e9c6f337b4c84eb77af907b2cbc55`
  (the public `submission` tag checked on 7 December 2026 points at this revision)
- **Release with demo video asset**
  `https://github.com/Aditya2375/vigil/releases/tag/v0.1-demo`
- **Demonstration video (Drive)**
  `https://drive.google.com/file/d/1lDQupq3uWRGDoj0CQQ0YoPXM2yknYo0S/view`
- **Drive folder (all materials)**
  `https://drive.google.com/drive/folders/186Rxhmgq3vVnGqC1RFoWVo62mHZjdKKd`

## Files in the Drive folder

| File | What it is |
| --- | --- |
| Vigil-Technical-Proposal.pdf | Threat model, policy model, architecture, detection, decision logic, novelty (5 pages) |
| Vigil-Architecture.png / .pdf | Broker placement, trust boundaries, data flows, Sentinel kit adapter |
| Vigil-Demo.mp4 | About 5 minutes, captioned, no voiceover: team intro, architecture, all four decision outcomes with explanations, live injection and exfiltration interception, Bronze Milestone run on the Sentinel Sandbox kit (Replay mode) ending BRONZE: PASS with audit test and pinned commit, audit-chain tamper detection, runtime policy update on the standalone broker, benchmark. The Bronze run is a local Replay run, not an organizer-run score |
| Vigil-Security-Evaluation.pdf | Local-suite metrics, held-out first-run result, Sentinel kit Replay-mode results (Bronze PASS on a local run, full-replay and audit-test numbers), false negative/positive analysis, known bypass vectors. States plainly that Replay runs are local, not an organizer-run score |
| Vigil-Bronze-Proof.txt | Raw terminal output of a Bronze run on a fresh kit unzip at the pinned commit, ending BRONZE: PASS, with the commit SHA and the BLOCK lines from the audit view |
| Vigil-Additional-Links.pdf | This document |

## Local reproduction

The following commands describe the archived workflow at the pinned tag. At that tag, use `uv run python scripts/demo.py`
for the decision walkthrough, `uv run python scripts/bench.py` for
metrics, `bash scripts/run_bronze.sh <kit-path>` for the Bronze check,
and `vigil-audit test` for the tamper-detection proof.
