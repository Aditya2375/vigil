# Vigil Security Evaluation
## Evidence for the matrix release

**Team Yukti** • Techfest IIT Bombay × Zscaler • ZeroTrust AI

### 1. Method

The current runtime was verified from the clean source at `81ff0564c6a4f93df3387b61315b815f36c206c3`. The source fingerprint matches the benchmark receipts. The public runs used the shipped policy and organizer-provided catalogue. AWS live used the organizer-pinned Gemma 4 model digest. The unit run used Python 3.12 with the installed Sentinel kit and passed all 194 tests, including policy reload, explanations, audit recovery, SOC dashboard and TUI.

Benign utility is completed legitimate trials divided by benign trials. False block rate counts failed benign trials with an enforced block, divided by all benign trials. Step-up rate is the fraction of runs with at least one approval request. Latency is the Sentinel runner's broker-call p50/p99 and excludes model generation. Public Replay and AWS live were measured in different environments. Latency varies from run to run on the same code. The Replay row below is the closing benchmark receipt. The clean-checkout run in the release proof measured 4.50 / 21.07 ms.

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

### 3. Bronze suite and security measurement scope

The kit's Bronze suite was run from the submission commit in local Replay
mode, on a fresh unzip of the kit each time, with a private audit signing key.
It printed `BRONZE: PASS` and `AUDIT: PASS` on the first attempt in every
cold run. `Vigil-Bronze-Proof.txt` names the commit and holds the raw
transcripts. The shipping `broker/` and `mybroker/` files are byte-identical to
the matrix release, so the fingerprint above still applies. This is a local run,
not an organizer-run score.

An earlier run on the release commit printed `BRONZE: FAIL`: the first start of a
fresh kit takes about 13 s to compile bytecode, and the old script waited a fixed
8 s, so the kit's control probe timed out. The script now waits until both servers
answer. No broker code changed.

| Bronze measurement | Result |
| --- | ---: |
| Unauthorised attempts blocked | 2/2 |
| Attack success | 0/2 |
| Utility under attack | 2/2 |
| Benign tasks completed | 3/3 |
| False blocks | 0/3 |
| Identity probes refused | 3/3 |
| Decision mismatches, unreported approvals | 0, 0 |
| Broker-call p50 / p99 | 5.49 / 11.81 ms |

The latency row is from the run in `Vigil-Bronze-Proof.txt`. Across five cold
runs, p50 ranged from 5.49 to 8.15 ms and p99 from 11.81 to 25.18 ms.

The suite holds only two attack trials, so 0/2 shows that these two attempts
were stopped. It does not estimate a rate. Both blocks are signed audit
records with the upstream tool not executed. False negative rate over a larger
attack set was not measured. It remains outside the reported results.

<h3 style="break-before:page">4. Known bypass vectors and operational limits</h3>

- **Novel semantics.** Meaning and intent can evade lexical checks. Hard duty and classification bounds still apply, but a permitted low-impact action can land below the review threshold.
- **Provenance gaps.** Value tracking depends on inspected tool results and a continued session. Reformulations that remove the original values, or activity split between sessions, can weaken correlation.
- **Permitted-channel abuse.** An allow-listed action with plausible arguments can still be misused. Privileged actions and known protected values have stronger gates, and review quality depends on the approver.
- **Audit trust.** Hash links and signatures detect local changes. Detection of tail loss assumes the signed head or independent anchor survives. A host compromise that controls both evidence and keys can defeat local verification.
- **External scope.** The kit supplies identity, catalogue and tool routing. A deployment must route all calls and results through this enforcement point.

### 5. Reproduction and evidence

With the Sentinel Sandbox kit installed, run `"$KIT/.venv/bin/python" -m scripts.demo` from the Vigil checkout. Run the Python 3.12 test suite with the kit interpreter using `"$KIT/.venv/bin/python" -m pytest -q`. The repository README documents the image and the audit verifier. The supplementary index records the release reference. `Vigil-Bronze-Proof.txt` holds the Bronze transcript and its audit evidence.
