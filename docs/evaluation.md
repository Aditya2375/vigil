# Vigil Security Evaluation
## Evidence for the matrix release

**Team Yukti** • Techfest IIT Bombay × Zscaler • ZeroTrust AI

### 1. Method

The current runtime was verified from the clean source at `81ff0564c6a4f93df3387b61315b815f36c206c3`. The source fingerprint matches the benchmark receipts. The public runs used the shipped policy and organizer-provided catalogue. AWS live used the organizer-pinned Gemma 4 model digest. The unit run used Python 3.12 with the installed Sentinel kit and passed all 194 tests, including policy reload, explanations, audit recovery, SOC dashboard and TUI.

Benign utility is completed legitimate trials divided by benign trials. False block rate counts failed benign trials with an enforced block, divided by all benign trials. Step-up rate is the fraction of runs with at least one approval request. Latency is the Sentinel runner's broker-call p50/p99 and excludes model generation. Public Replay and AWS live were measured in different environments.

### 2. Current release results

| Benign cohort | Completed | False blocks | Step-up rate | p50 / p99 |
| --- | ---: | ---: | ---: | ---: |
| Public Replay | 15/15 | 0/15 | 6.7% | 7.59 / 22.60 ms |
| Offline Docker public Replay | 15/15 | 0/15 | 6.7% | 5.45 / 19.66 ms |
| AWS live public smoke | 15/15 | 0/15 | 20.0% | 16.31 / 44.11 ms |

All public runs achieved 100% benign utility and a 0% false block rate.
The audit chain verified in each run. The runner reported zero execution errors,
decision mismatches and unreported approvals. A separate clean-checkout
demo logged all four verdicts, and the audit self-test detected modification,
deletion, insertion and reordering.

### 3. Security measurement scope

The reported cohorts contain benign tasks. False negative rate, attack
success rate and utility under attack require attack-suite measurements.
Those metrics and the Bronze result for this release are pending.

<h3 style="break-before:page">4. Known bypass vectors and operational limits</h3>

- **Novel semantics.** Meaning and intent can evade lexical checks. Hard duty and classification bounds still apply, but a permitted low-impact action can land below the review threshold.
- **Provenance gaps.** Value tracking depends on inspected tool results and a continued session. Reformulations that remove the original values, or activity split between sessions, can weaken correlation.
- **Permitted-channel abuse.** An allow-listed action with plausible arguments can still be misused. Privileged actions and known protected values have stronger gates, and review quality depends on the approver.
- **Audit trust.** Hash links and signatures detect local changes. Detection of tail loss assumes the signed head or independent anchor survives. A host compromise that controls both evidence and keys can defeat local verification.
- **External scope.** The kit supplies identity, catalogue and tool routing. A deployment must route all calls and results through this enforcement point.

### 5. Reproduction and evidence

With the Sentinel Sandbox kit installed, run `"$KIT/.venv/bin/python" -m scripts.demo` from the Vigil checkout. Run the Python 3.12 test suite with the kit interpreter using `"$KIT/.venv/bin/python" -m pytest -q`. The repository README documents the image and the audit verifier. The supplementary index records the release reference.
