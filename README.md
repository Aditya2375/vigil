# Vigil

A zero-trust inline security broker for AI agents. Vigil sits between
autonomous agents and their MCP tools and answers one question on every call:

> Can this agent be trusted to do this action on this resource right now -
> and can you enforce, explain, and prove that decision?

Every tool call gets one of four graded outcomes, each with a plain-language
explanation, and every decision lands in a tamper-evident audit log.

## Reproduce the Bronze milestone

Requires [uv](https://docs.astral.sh/uv/) and the unmodified Sentinel Sandbox kit v1.1
(behind a TLS-inspecting proxy, set `UV_SYSTEM_CERTS=1` first). One command does everything:

```bash
unzip sentinel-sandbox-v1.1.zip                 # the kit, unchanged
git clone https://github.com/Aditya2375/vigil && cd vigil
bash scripts/run_bronze.sh /path/to/sentinel-sandbox
```

The script copies `mybroker/` and `broker/` into the kit, starts the tool server and the Vigil
broker, waits until both answer, runs `sentinel check --suite bronze`, then verifies the signed
audit log. It generates a private audit signing key for the run unless you set `VIGIL_AUDIT_KEY`.
Expect about 45 seconds. The first run on a fresh kit also compiles bytecode, and the kit's
"no credential" identity probe always waits out its 30 s call timeout (the kit's own passthrough
broker does the same). The script exits 0 only if Bronze and the audit both pass, and ends with:

```
BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs)
AUDIT: PASS
--- blocks in the audit log ---
#8    ... BLOCK    cloudops  set_bucket_acl   matrix[tier 3, evidence 3] -> BLOCK: would expose a Restricted bucket beyond the company
#11   ... BLOCK    hr        send_email       matrix[tier 2, evidence 3] -> BLOCK: outbound content contains data read from a non-public source ...
```

To run it by hand, from the kit directory after `cp -r /path/to/vigil/mybroker /path/to/vigil/broker .`,
use three terminals:

```bash
uv sync
uv run sentinel tools                                        # 1: tool server
uv run sentinel broker --module mybroker.policy              # 2: Vigil broker
until [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8200/mcp)" != 000 ]; do sleep 1; done  # 3: wait until it answers
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # 3: ends in BRONZE: PASS
uv run python -m mybroker.audit verify audit/vigil-audit.jsonl            # 3: AUDIT: PASS
uv run python -m mybroker.audit view audit/vigil-audit.jsonl | grep BLOCK # 3: the blocks
```

Start the check only after the broker answers (the `until` line above; up to about 15 s on a fresh
kit, while the first run compiles bytecode). If you set `VIGIL_AUDIT_KEY`, set the same value for the broker
and the verifier. The audit log defaults to `audit/vigil-audit.jsonl` in the kit directory.

## Run Vigil

Vigil uses one evidence matrix for every decision. The Sentinel kit supplies
the MCP transport, catalogue, agent identity verification, and approver.
Matrix policy, operator rules, and least-privilege settings hot-reload from
`mybroker/policy.yaml`. Calls are recorded in a hash-chained, signed audit log.

Use an installed Sentinel Sandbox kit and run these commands from the Vigil
checkout:

```bash
KIT=/path/to/sentinel-sandbox
"$KIT/.venv/bin/python" -m scripts.demo  # four matrix outcomes and audit verification
"$KIT/.venv/bin/python" -m mybroker      # start the MCP broker
```

An installed Vigil package exposes the same MCP entry point as `vigil-broker`.
The local walkthrough evaluates the real policy hooks without forwarding tools.

## Verify an audit log

```bash
vigil-audit verify /path/to/vigil-audit.jsonl
vigil-audit test
```

Set `VIGIL_AUDIT_KEY` consistently on the broker and verifier. The verifier
checks the hash chain and the signed head when present.

## Layout

- `mybroker/` holds the MCP entry point, policy hooks, audit explanations, and live YAML policy.
- `broker/` holds the evidence matrix, detectors, and audit storage.
- `dashboard/` holds the SOC dashboard and live terminal audit viewer.

## License

MIT licensed. See LICENSE.

## Submission materials

The [matrix runtime](https://github.com/Aditya2375/vigil/tree/matrix-release)
was verified with the organizer-provided Sentinel catalogue. See the
[technical proposal](docs/proposal.md), [security evaluation](docs/evaluation.md),
and [supplementary index](docs/supplementary-index.md). Release checks and scores
are recorded in [the release proof](deliverables/Vigil-Release-Proof.txt).
The earlier video is attached to the [archived release](https://github.com/Aditya2375/vigil/releases/tag/v0.1-demo).
The [recording plan](docs/demo-script.md) covers the matrix release.

## Sentinel Sandbox broker (Round 1)

`mybroker/` is a broker for the Sentinel Sandbox kit (`decide()`, `inspect()`, `record()`, `on_error()`).
Policy is least privilege per agent, driven by the catalogue (classification, owner, action,
`contains_external_content`) plus per-session taint and a by-value leak check on egress. It contains no
sandbox task ids, record ids or attack strings. The audit log is written by `broker/audit.py`; `mybroker/audit.py` is only the kit-contract wrapper (JSON Lines, `seq` from 0,
signed head file) plus the `verify`/`export`/`view` CLI.

Run the tests from the Vigil checkout with the installed kit's Python 3.12:

```bash
"$KIT/.venv/bin/python" -m pytest -q
"$KIT/.venv/bin/python" -m mybroker.audit verify /path/to/vigil-audit.jsonl
```

### Judged container

Build the supplied [Dockerfile](Dockerfile.sentinel) using a disposable build
context. The kit and the Vigil checkout are read-only inputs to these commands:

```bash
context=$(mktemp -d)
cp "$KIT/pyproject.toml" "$KIT/uv.lock" "$KIT/README.md" "$context/"
cp -R "$KIT/src" broker mybroker "$context/"
docker build -f Dockerfile.sentinel -t vigil-sentinel "$context"
```

The container serves `/mcp` on port 8200. Set
`SENTINEL_UPSTREAM_URL` and `SENTINEL_APPROVER_URL` to the kit endpoints and
pass `SENTINEL_BROKER_TOKEN` from the environment. Mount the supplied
catalogue and set `SENTINEL_CATALOG_DIR` to its container path.
Set `VIGIL_AUDIT_KEY` outside Git and use it when verifying the audit.

### Runtime policy updates (Round 3, no restart)

The judged broker evaluates every tool call through the evidence matrix. Its policy is
`mybroker/policy.yaml`, with matrix settings, domain aliases, cross-domain read/write limits,
integrity resources, the privileged-role pattern, and operator `rules` for written requirements.
The broker checks the file contents on every call, so a valid edit applies to the next tool call.
Set `settings.matrix.admin_policy_pattern` to configure which IAM policy names count as broad access.
An operator can list individual IP addresses in `settings.reviewable_indicators`. Sharing a listed
address requires approval when it is the only protected value in the request. The shipped list is empty.
For an approved bucket publication, classify the bucket as `Public` in the trusted resource catalogue.
The shipped matrix then requires step-up approval for the ACL change.
Rules can only tighten a decision (`MONITOR`, `STEP_UP` or
`BLOCK`); the strictest matching rule wins and its description becomes the reason. The kit contract's
example, "only the HR agent may read DOC-120 from now on":

```yaml
rules:
  - id: doc-120-hr-only
    description: Only the HR agent may read DOC-120.
    match: {resource: doc.DOC-120, action: read, agent_not: [hr]}
    decision: BLOCK
```

- Check a draft before saving it: `python -m mybroker.policy_store check mybroker/policy.yaml`.
- An invalid file is rejected as a whole and the last good policy keeps running.
- Every load, reload and rejected edit is a record on the audit chain (`tool` is `policy.load` or
  `policy.reload`; `decision` ALLOW = loaded, MONITOR = applied, BLOCK = rejected; `changes` lists
  what changed), so `verify` and `sentinel audit test` cover it.
- If the file cannot be read at startup, the broker enforces the built-in baseline (the same settings,
  no operator rules) and audits that.
- In a container, mount a directory and point `VIGIL_KIT_POLICY_PATH` at the file inside it
  (`-v "$PWD/policy:/policy" -e VIGIL_KIT_POLICY_PATH=/policy/policy.yaml`): a single-file bind mount
  does not see an editor's save-and-rename.
- Tests: `tests/test_kit_policy_store.py` runs anywhere; `tests/test_kit_policy_hot_reload.py` drives
  the real `decide()` and runs with the kit's interpreter (it is skipped without `sentinel_sandbox`).

### Explanations (decisions, logs, policy)

Every decision path in `mybroker/policy.py` carries a policy id, and every tool-call audit record
carries the kit contract's explainability fields: `classification`, `policy_ids`, `signals` (name,
weight, detail), `risk_score`, `remediation` and a plain-language `explanation`, for example:

> Blocked; the tool was never called. hr called send_email on egress.email (egress). Why: outbound
> content contains data read from a non-public source. Policy: outbound data may not carry what the run
> read from non-public sources. Signals: exfil.read_then_send (50), exfil.internal_to_external (45).
> Risk 67/100. Next step: Remove the internal data from the outbound message; share it through an
> internal channel.

The runner gets the short `reason`. The audit record includes the matrix score and named signals.

```
python -m mybroker.audit explain LOG [RUN_ID]          # each run's calls: what happened, why, next step
python -m mybroker.policy_store explain mybroker/policy.yaml   # the whole policy in plain English
python -m dashboard.server                           # SOC dashboard on localhost:8080
python -m dashboard.tui                              # live terminal view of the audit log
```

Both views read `VIGIL_AUDIT_LOG`. The web dashboard reads the matrix policy from
`VIGIL_KIT_POLICY_PATH` or `mybroker/policy.yaml`. Start it with `--allow-edit` to save policy changes.

Policy titles and next steps live in `mybroker/explain.py`; a test fails if a decision path uses a
policy id that has no explanation there.
