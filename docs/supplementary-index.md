# Vigil: supplementary materials index

Team Do You Care, ZeroTrust AI (Techfest 2026-27)

Everything for this submission lives in one Drive folder. This index
is the master map.

| Item | File | What it is |
| --- | --- | --- |
| Technical Proposal | Vigil-Technical-Proposal.pdf | Threat model, policy model, architecture, detection, decision logic, novelty (3 pages) |
| Architecture diagram | Vigil-Architecture.png / .pdf | Broker placement, trust boundaries, data flows, Sentinel kit adapter |
| Code repository | github.com/Aditya2375/vigil | MIT, pinned commit SHA below |
| Demonstration video | Vigil-Demo.mp4 | About 1.5 min, captioned, no voiceover: intro, architecture, live injection and exfiltration interception, benchmark, runtime policy update, tamper detection (Replay-style local recordings, no Sentinel run) |
| Security Evaluation Report | Vigil-Security-Evaluation.pdf | Local-suite metrics, held-out first-run result, Sentinel kit Replay-mode results (Bronze PASS on a local run, full-replay and audit-test numbers), false negative/positive analysis, known bypass vectors. States plainly that Replay runs are local, not an organizer-run score |

Pinned commit: e03a5b7108dde1e6c55c77176112b1053bb5b83f (the repo tag
`submission` points at the same commit; this index entry is recorded in the
commit that follows it).

Local reproduction: clone the repo, `uv run python scripts/demo.py` for the
decision walkthrough, `uv run python scripts/bench.py` for metrics,
`vigil-audit test` for tamper-detection proof.
