# Vigil: supplementary materials index

Team Do You Care, ZeroTrust AI (Techfest 2026-27)

Everything for this submission lives in one public Drive folder. This index
is the master map.

| Item | File | What it is |
| --- | --- | --- |
| Technical Proposal | Vigil-Technical-Proposal.pdf | Threat model, policy model, architecture, detection, decision logic, novelty (5 pages max) |
| Architecture diagram | Vigil-Architecture.png / .pdf | Broker placement, trust boundaries, data flows |
| Code repository | github.com/Aditya2375/vigil | Public, dual MIT OR Apache-2.0, pinned commit SHA below |
| Bronze Milestone proof | bronze-output.txt + bronze-audit.jsonl | sentinel check --suite bronze ending BRONZE: PASS, plus the audit log from that run |
| Demonstration video | Vigil-Demo.mp4 | 5-7 min: intro, live injection + exfil interception, Bronze blocks, all four outcomes, tamper detection |
| Security Evaluation Report | Vigil-Security-Evaluation.pdf | Metrics, false negative/positive analysis, known bypass vectors |

Pinned commit: TBD (recorded at submission; the repo tag `submission` points
at the same commit).

Local reproduction: clone the repo, `uv run python scripts/demo.py` for the
decision walkthrough, `uv run python scripts/bench.py` for metrics,
`vigil-audit test` for tamper-detection proof.
