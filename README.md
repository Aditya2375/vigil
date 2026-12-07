# Vigil

A zero-trust inline security broker for AI agents. Vigil sits between
autonomous agents and their MCP tools and answers one question on every call:

> Can this agent be trusted to do this action on this resource right now -
> and can you enforce, explain, and prove that decision?

Every tool call gets one of four graded outcomes, each with a plain-language
explanation, and every decision lands in a tamper-evident audit log.

## What it does

- **Identity** - verifies short-lived HMAC identity tokens; rejects expired,
  replayed, spoofed, or malformed tokens before anything else runs.
- **Detection** - three detector families, all generic (no memorised attack
  strings): prompt injection (direct and indirect, including base64/hex
  evasion, zero-width characters, homoglyph mixing, chat-markup smuggling),
  sensitive-data exfiltration (secret patterns, classification mismatches,
  read-then-send flows, bulk transfers), and tool abuse (out-of-policy tools,
  rate bursts, sensitivity jumps, escalation phrasing).
- **Decisions** - combines identity, adaptive trust, risk signals, resource
  sensitivity and policy into ALLOW, ALLOW_WITH_MONITORING,
  STEP_UP_VALIDATION, or BLOCK. The explanation names the triggered signals,
  the policy applied, and what to do next.
- **Policy** - human-readable YAML, one section per agent: tool allow-lists,
  resource ceilings, external-send ceilings, rate budgets. Hot-reloads on
  change without a restart.
- **Audit** - append-only JSON Lines, SHA-256 hash-chained and HMAC-signed.
  The verify command catches modification, insertion, deletion, and
  reordering. Ships to a SIEM as-is.
- **Adaptive trust** - per-agent trust scores that tighten thresholds for
  repeatedly-flagged agents and relax them for clean ones.

## Run the demo

```bash
uv run python scripts/demo.py
```

Runs benign and attack-shaped calls through the broker, prints every decision
with its explanation, verifies the audit chain, then tampers with a copy of
the log and catches it.

## Run the broker

```bash
docker build -f Dockerfile.broker -t vigil-broker .
docker run --network none -i vigil-broker
```

`Dockerfile.broker` builds this standalone demo broker only. The judged
Sentinel Sandbox image is `Dockerfile.sentinel` (next section) - do not
build `Dockerfile.broker` expecting the kit MCP service.

The broker speaks newline-delimited JSON on stdin/stdout - one tool call per
line, one verdict per line. It also answers JSON-RPC 2.0 in MCP shape:
`tools/list`, `tools/call` (verdict on a call), `tools/scan_result`
(verdict on a tool result before the agent sees it; risky results are
withheld), `policy.reload`, and `step_up.resolve` (records the human's
step-up decision on the audit chain). All configuration is via environment variables
(`VIGIL_POLICY_PATH`, `VIGIL_AUDIT_LOG`, `VIGIL_HMAC_KEY`, thresholds).

## Verify an audit log

```bash
vigil-audit verify /path/to/vigil-audit.jsonl
vigil-audit verify /path/to/vigil-audit.jsonl --anchor /path/to/vigil-audit.anchor.jsonl
vigil-audit test   # self-test: proves tamper detection works
```

The audit chain also drops periodic anchor checkpoints into a second,
independently keyed log (and can POST them to an external anchor), so even a
consistent rewrite of the main log's tail is detectable.

## Layout

```
broker/            the enforcement point
  identity.py      token verification (anti-replay, anti-spoof)
  policy.py        YAML policy engine with hot reload
  detection/       injection, exfiltration, abuse detectors
  decision.py      four-outcome decision engine + explanations
  audit.py         hash-chained, HMAC-signed audit log + verifier + anchor checkpoints
  model_signal.py  optional caution-only local-model signal (off by default)
  trust.py         adaptive per-agent trust scores
  core.py          the pipeline: identity -> detect -> decide -> audit
policies/          least-privilege policy for the Acme Global agents
scripts/demo.py    the demo above
scripts/heldout.py the frozen held-out evaluation set
dashboard/         real-time SOC web dashboard + terminal UI (bonus):
                   audit explorer with filters, policy view/edit with
                   hot reload, one-click audit-chain verification
docs/              proposal, security evaluation, threat model, model-signal note
```

## License

MIT licensed. See LICENSE.

## Demo video

The submission video runs 5 minutes, inside both the problem statement's
5-to-7-minute window and the kit's 3-to-5-minute guidance: team intro, live
interception of prompt injection and exfiltration, the Bronze run, all four
decision outcomes with explanations, tamper detection and runtime policy
adaptation on the standalone broker (`docs/demo-script.md` is the shot list with exact segment
boundaries). It is assembled from real terminal recordings with the
pipeline below and attached to the
[v0.1-demo release](https://github.com/Aditya2375/vigil/releases/tag/v0.1-demo)
(the release asset is refreshed to the current render at each re-pin; an
earlier 90-second cut was retired).
Regenerate it from the current tree (needs `ffmpeg`; replay mode, no model required):

```
uv sync --extra video
bash scripts/record_segments.sh          # real terminal recordings (.cast)
python scripts/cast_to_mp4.py recordings/injection.cast /tmp/vigil-segments/injection.mp4   # ... per segment
python scripts/make_video.py /tmp/vigil-segments /tmp/vigil-demo.mp4
```

## Sentinel Sandbox broker (Round 1)

`mybroker/` is a broker for the Sentinel Sandbox kit (`decide()`, `inspect()`, `record()`, `on_error()`).
Policy is least privilege per agent, driven by the catalogue (classification, owner, action,
`contains_external_content`) plus per-session taint and a by-value leak check on egress. It contains no
sandbox task ids, record ids or attack strings. The audit log is written by the same engine as the standalone
broker (`broker/audit.py`); `mybroker/audit.py` is only the kit-contract wrapper (JSON Lines, `seq` from 0,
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
`CMD` (`uv run --no-sync sentinel broker --module mybroker.policy`) is the
same invocation `scripts/run_bronze.sh` uses to start the broker for the
passing Bronze and full-replay runs - so the container runs exactly the
code the local checks exercise.
Set `VIGIL_AUDIT_KEY` to change the HMAC key. Live-model results are not claimed; the live harness is validated against a stub model (docs/live-mode.md) and the intended local Gemma (~16 GB) does not fit in the build container.

### Runtime policy updates (Round 3, no restart)

The judged broker's policy is `mybroker/policy.yaml`: the engine's settings (domain aliases,
cross-domain read/write limits, integrity resources, the privileged-role pattern) plus operator
`rules` for written requirements. The broker checks the file on every call (one `stat()`), so a saved
edit applies to the very next tool call. Rules can only tighten a decision (`MONITOR`, `STEP_UP` or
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

The short `reason` the runner sees is unchanged. To read them:

```
python -m mybroker.audit explain LOG [RUN_ID]          # each run's calls: what happened, why, next step
python -m mybroker.policy_store explain mybroker/policy.yaml   # the whole policy in plain English
```

Policy titles and next steps live in `mybroker/explain.py`; a test fails if a decision path uses a
policy id that has no explanation there.
