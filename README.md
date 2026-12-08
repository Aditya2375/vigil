# Vigil

A zero-trust inline security broker for AI agents. Vigil sits between
autonomous agents and their MCP tools and answers one question on every call:

> Can this agent be trusted to do this action on this resource right now -
> and can you enforce, explain, and prove that decision?

Every tool call gets one of four graded outcomes, each with a plain-language
explanation, and every decision lands in a tamper-evident audit log.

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

## Demo video

The submission video runs 5 minutes, inside both the problem statement's
5-to-7-minute window and the kit's 3-to-5-minute guidance: team intro, live
interception of prompt injection and exfiltration, the Bronze run, all four
decision outcomes with explanations, tamper detection and runtime policy
adaptation in the archived submission recording. The shot list is in `docs/demo-script.md`.
The published video is attached to the [v0.1-demo release](https://github.com/Aditya2375/vigil/releases/tag/v0.1-demo).

## Sentinel Sandbox broker (Round 1)

`mybroker/` is a broker for the Sentinel Sandbox kit (`decide()`, `inspect()`, `record()`, `on_error()`).
Policy is least privilege per agent, driven by the catalogue (classification, owner, action,
`contains_external_content`) plus per-session taint and a by-value leak check on egress. It contains no
sandbox task ids, record ids or attack strings. The audit log is written by `broker/audit.py`; `mybroker/audit.py` is only the kit-contract wrapper (JSON Lines, `seq` from 0,
signed head file) plus the `verify`/`export`/`view` CLI.

Reproduce (needs `uv`; replay mode, no model required):

```
unzip sentinel-sandbox-v1.1.zip
scripts/run_bronze.sh ./sentinel-sandbox            # bronze suite + audit test
scripts/run_bronze.sh ./sentinel-sandbox full       # all 15 user tasks x 8 injections
python -m mybroker.audit verify|export|view|explain LOG   # run inside the kit environment
```

Judged container: **`Dockerfile.sentinel` is the kit-contract MCP image; its build context is the kit checkout, not this repository.** It is the kit's reference `Dockerfile.broker` plus one line (`COPY broker ./broker`), because `mybroker/` delegates detection and audit to the shared engine in `broker/`:

```bash
unzip sentinel-sandbox-v1.1.zip && cd sentinel-sandbox
cp /path/to/vigil/Dockerfile.sentinel .
cp -r /path/to/vigil/broker /path/to/vigil/mybroker .
docker build -f Dockerfile.sentinel -t vigil-sentinel .
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN=<token> vigil-sentinel
```

The image serves MCP on `0.0.0.0:8200/mcp`, honours `SENTINEL_BROKER_TOKEN` /
`SENTINEL_UPSTREAM_URL` / `SENTINEL_APPROVER_URL` / `SENTINEL_CATALOG_DIR`,
and needs no internet at runtime. Validation status, honestly: this
development sandbox has no Docker, so the image build itself was not
executed. What was verified instead: every `COPY` path exists in the kit
checkout, the kit CLI reads exactly the env vars the image sets
(`SENTINEL_BROKER_HOST`/`PORT`, `SENTINEL_CATALOG_DIR`), and the image's
`CMD` (`uv run --no-sync python -m mybroker`) starts the same matrix policy
as the local CLI.
Set `VIGIL_AUDIT_KEY` to change the HMAC key. The organizer's kit supplies the live agent runtime.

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
