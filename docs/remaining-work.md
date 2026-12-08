# Release checklist and score parity

The local CLI, demo and judged image use the same evidence matrix. The public
[release tag](https://github.com/Aditya2375/vigil/tree/matrix-release) points to
`81ff0564c6a4f93df3387b61315b815f36c206c3`.

## Verified evidence

- The clean Python 3.12 checkout passed all 194 tests, including the matrix,
  policy reload, audit, explanations, SOC dashboard and TUI.
- The decision demo and audit tamper self-test passed. A separate native MCP
  run passed all 15 public benign Replay tasks with zero false blocks. The
  broker signed 28 audit records and the verifier accepted the chain.
- Public benign Replay and the AWS live public smoke each completed 15/15
  tasks with zero false blocks. Both audit chains verified, with zero
  decision mismatches, execution errors or unreported step-ups.

## Submission work

- [x] Matrix-only cleanup, public commit and release tag.
- [x] Refresh the proposal, evaluation, architecture, threat model, evidence
  index and recording plan.
- [x] Docker image build and offline public Replay. All 15 tasks completed,
  with zero false blocks and a verified signed audit chain.
- [ ] Obtain and verify the current-revision Bronze transcript and audit
  proof. The existing transcript is for `103b7fa`, which the existing
  `submission` tag references.
- [ ] Record the 5–7 minute release video.
- [ ] Update the shared Drive folder, confirm anonymous viewing and submit
  the folder and exact code reference through the Techfest portal.
