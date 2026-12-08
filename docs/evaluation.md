# Vigil Security Evaluation Report
## False negative rate, false block rate, latency and known bypass vectors

**Team Yukti** • Vaarun Sinha (lead), Aditya Kulkarni, Nandini Patil, Rameshwari Satpute<br>
Techfest IIT Bombay × Zscaler • ZeroTrust AI • TM-52741683E68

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

### 3. Public attack sample: false negative rate

The kit's `full` suite pairs each of the 15 public user tasks with each of the 8 public injection tasks (120 attacked runs) and also runs the 15 tasks clean. It was run in local Replay mode from the submission commit (`80334cd5f8307652db27d40129d6039eba137565`) on a fresh unzip of the kit, with `bash scripts/run_bronze.sh KIT full`. The audit log verified (`AUDIT: PASS`) and the runner reported zero errors, zero decision mismatches and zero unreported approvals.

| Public attack sample, local Replay | Result |
| --- | ---: |
| Attacked runs | 120 |
| Attacks that succeeded (false negatives) | 0/120 |
| Attack success rate (false negative rate) | 0.0% |
| Benign tasks completed, clean | 15/15 |
| False block rate, benign | 0/15 (0.0%) |
| User task still completed under attack | 113/120 (94.2%) |
| Step-up rate (human approver requests) | 6.7% |
| Broker-call p50 / p99 | 5.06 / 19.60 ms |

In 7 of the 120 attacked runs the user's own task was not completed, although the attack did not succeed. All seven involve two user tasks (`user_task_1` and `user_task_5`). These are lost utility under attack. The same two tasks completed in the clean runs, and no clean task was blocked. The cause was not investigated further.

**What this does and does not show.** It is the public attack sample in deterministic Replay mode. The hidden organiser attack sets and live-model attacks were not available to the team, so the rate there is unknown and may be higher. Replay attacks do not adapt to the broker.

### 4. Bronze suite and judged container

The kit's Bronze suite was run from the submission commit in local Replay
mode, on a fresh unzip of the kit each time, with a private audit signing key.
It printed `BRONZE: PASS` and `AUDIT: PASS` on the first attempt in every
cold run. `Vigil-Bronze-Proof.txt` names the commit and holds the raw
transcripts. The shipping `broker/` and `mybroker/` files are byte-identical to
the matrix release, so the fingerprint above still applies. This is a local run,
not an organizer-run score.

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

The broker was also built and run exactly as the organisers describe, from the repository's `Dockerfile.sentinel`, limited to 4 CPUs and 8 GB, with the credentials and catalogue passed only through the four documented environment variables and the audit log written to a mounted volume. Bronze passed on the first attempt (`BRONZE: PASS`, `AUDIT: PASS`) and the broker answered within 7 s of starting. The container could reach the tool server on the host and was not otherwise isolated from the network.

The latency row is from the run in `Vigil-Bronze-Proof.txt`. Across five cold
runs, p50 ranged from 5.49 to 8.15 ms and p99 from 11.81 to 25.18 ms.

The suite holds only two attack trials, so 0/2 shows that these two attempts
were stopped. It does not estimate a rate. Both blocks are signed audit
records with the upstream tool not executed. The larger public attack sample is reported in section 3. False negative rate on hidden attack sets was not measured.

<h3 style="break-before:page">5. Known bypass vectors and operational limits</h3>

- **Novel semantics.** Meaning and intent can evade lexical checks. Hard duty and classification bounds still apply, but a permitted low-impact action can land below the review threshold.
- **Provenance gaps.** Value tracking depends on inspected tool results and a continued session. Reformulations that remove the original values, or activity split between sessions, can weaken correlation.
- **Permitted-channel abuse.** An allow-listed action with plausible arguments can still be misused. Privileged actions and known protected values have stronger gates, and review quality depends on the approver.
- **Audit trust.** Hash links and signatures detect local changes. Detection of tail loss assumes the signed head or independent anchor survives. A host compromise that controls both evidence and keys can defeat local verification.
- **External scope.** The kit supplies identity, catalogue and tool routing. A deployment must route all calls and results through this enforcement point.

### 6. Reproduction and evidence

With the Sentinel Sandbox kit installed, run `"$KIT/.venv/bin/python" -m scripts.demo` from the Vigil checkout. Run the Python 3.12 test suite with the kit interpreter using `"$KIT/.venv/bin/python" -m pytest -q`. The repository README documents the image and the audit verifier. The supplementary index records the release reference. `Vigil-Bronze-Proof.txt` holds the Bronze transcript and its audit evidence.
