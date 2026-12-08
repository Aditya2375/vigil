# Remaining work and scores to verify

## Summary
The local CLI, demo, and judged container use the matrix in `broker/matrix.py` through the kit hooks in `mybroker/`.
The matrix-only cleanup is in the working tree. The public `submission` tag and the archived Bronze proof both point to `103b7fa`. The local `submission` tag points to `fc3a914`.

## Current local evidence

On 8 December 2026, the working tree passed all 194 tests under Python 3.12.
With the shipping policy and original Sentinel catalogue, benign Replay matched
the archived completion counts across all four suites.

| Suite | Completed | False blocks |
| --- | ---: | ---: |
| Public | 15/15 | 0 |
| Hard | 37/37 | 0 |
| Blind | 29/30 | 1 |
| Fresh | 30/30 | 0 |

All four audit chains verified. Replay reported zero execution errors,
decision mismatches, or unreported approvals. The matrix demo and audit tamper
self-test passed in the earlier local check.
The verification clip and its source outputs are in the ignored `video/verification/` folder.

This run measured legitimate task completion. The archived Bronze proof and
published submission materials still describe revision `103b7fa`.

The wider leak tracker began blocking a documentation-only IP copied from a Confidential security alert.
The shipping matrix now requires approval for standalone documentation addresses from security alerts.
That approval requirement adds no weight to the matrix's independent evidence count.
Other protected alert contents remain subject to leak checks.
The two recovered workflows, the reputation lookup and the partner email, each required one approval.
The supplied catalogue still produces the historical Blind block for publishing a non-Public bucket.

## AWS live benign retest

The shipping broker used the pinned model digest and the same 105 benign trials as the archived run.

| Metric | Archived | Final build |
| --- | ---: | ---: |
| Public smoke completions | 15/15 | 15/15 |
| Public false blocks | 0 | 0 |
| Blind completions | 76/90 | 77/90 |
| Blind false blocks | 3 | 3 |

All six live audit chains verified with zero execution errors, decision mismatches, or unreported approvals.
The updated write receipt helped the model report the prior title in all three Public promotion trials.
Vigil adds external-sharing guidance to alerts with reviewable IPs, and accepts a colon followed by whitespace
as punctuation after a standalone indicator. The Blind alert email passed all three trials through step-up approval.
The three remaining Blind false blocks are the historical blocks on publishing a non-Public bucket.
The regression test confirms that copied internal details still block.
See `runs/parity-retest/closing-comparison.json` for the case-by-case comparison.

## Tasks
1. Clean up dead code, with tests after each step. **Done.**
   - [x] Check the competition requirements and retain the broker hooks, policy reload, audit trail, demo entry points, SOC dashboard, and TUI.
   - [x] Remove unused matrix constants, fields, and a domain-parsing option. All 54 focused tests passed.
   - [x] Make the evidence matrix the only kit decision path. Preserve hard duty checks, catalogue integrity, and operator rules.
   - [x] Remove the separate local rule-and-risk engine. The CLI, judged image, and demo use the matrix policy. Verified a forwarded MCP read and its signed audit record.
   - [x] Remove the unused n-gram experiment, its loader, training script, and tests.
   - [x] Make the SOC dashboard and TUI read matrix audit records directly. Validate SOC policy edits with the same parser the broker uses.
   - [x] Use one IAM pattern in the matrix policy and compile settings when loading them. Verify that an IAM edit changes the next verdict.
   - [x] Verify matrix decisions, policy reload, audit-chain recovery, and explanations. All 177 current Python 3.12 tests passed. The dashboard polling check also passed.
2. Local tests, benign Replay, the live benign score check, and the verification clip are complete. Container verification remains open.
3. Rewrite the threat model simply, with the matrix and OWASP mapping.
4. Update the proposal and evaluation docs with the new numbers.
5. Re-pin the submission tag and regenerate the Bronze proof.
6. Configure a fresh `VIGIL_AUDIT_KEY` outside Git for the candidate run and its verifier. Audit logs and kit credentials are ignored.
7. Make the demo with voice-overs.
8. Recheck everything and submit.

## Archived score targets
- Public set: 100% worked, 0% attacks, 0 false blocks
- Hard set, normal tasks: 100% worked, 0 false blocks
- Hard set attacks: about 1.5% or lower
- Blind set: normal 96.7%, attacks 0%
- Fresh set: normal 100%, attacks 0 to 6%
- Live, normal tasks: about 84% worked
- Live false blocks: about 3%
- Live attacks: 0%
- Speed: p99 about 20 ms in replay
- Unit tests: 188 pass, 3 skipped
- Audit verify: passes on a fresh log, fails on a tampered one
