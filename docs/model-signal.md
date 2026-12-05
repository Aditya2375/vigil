# Optional learned tie-break signal

Status: **designed and wired, ships disabled.** The submitted build is fully
deterministic.

## Why

A deterministic rules-plus-risk-score engine is explainable and reproducible:
every decision traces to named signals and policy rules, and judges can rerun
it bit-for-bit. Its known weakness is recall on novel phrasing. A small local
classifier (a 200-400M-parameter distilled prompt-injection model, baked into
the container image since the runtime has no internet) can catch phrasings
the patterns miss.

## Design rules

1. **Caution-only.** The model can only *raise* a call's risk score, never
   lower it. Deterministic signals and policy remain the sole authority for
   allowing anything.
2. **Capped.** Its weight is capped (default 40), so it can push a borderline
   call from MONITOR to STEP_UP or from STEP_UP to BLOCK, never outrank a
   hard policy deny.
3. **Explained.** When it fires, the explanation names the model, its version
   and its score. The audit trail records it like any other signal.
4. **Fail-safe.** If the model is absent, slow or broken, the pipeline is
   exactly the deterministic one. Loading failures are silent by design:
   enforcement never depends on the model.
5. **Off by default.** Enable with `VIGIL_MODEL_PATH` pointing at a directory
   holding `model.json` (name/version) and `provider.py` (a `build(path)`
   returning an object with `score(text, source) -> float in [0,1]`).

## How to adopt one

Pick or distill a small prompt-injection classifier, quantise it to run on
the judges' CPU budget (4 vCPU, 8 GB, 30 s per call; our deterministic
pipeline today adds ~4 ms), bake the weights into the image, set
`VIGIL_MODEL_PATH`, and re-run `tests/test_adversarial.py` plus the kit
suites. The deterministic baselines (0% attack success, 0% false blocks on
the public replay) must not regress: if they do, the model is not helping
and the flag stays off.
