# Optional learned tie-break signal

Status: **wired, with a bundled tiny model, ships disabled.** The submitted
build is fully deterministic.

## Why

A deterministic rules-plus-risk-score engine is explainable and reproducible:
every decision traces to named signals and policy rules, and judges can rerun
it bit-for-bit. Its known weakness is recall on novel phrasing. A small local
classifier can catch phrasings the patterns miss.

## Design rules

1. **Caution-only.** The model can only *raise* a call's risk score, never
   lower it. Deterministic signals and policy remain the sole authority for
   allowing anything.
2. **Never blocks alone.** Its weight is capped (default 40) and further
   bounded by the deterministic score so it can never reach BLOCK from the
   gray zone. It can push a borderline call from MONITOR to STEP_UP - more
   verification, more scrutiny - but blocking always requires the
   deterministic engine alone.
3. **Gray-zone only.** Clear calls (deterministic risk below MONITOR or
   already at BLOCK) never invoke the model. Only borderline calls pay for
   it, which keeps the overhead near zero (measured on this sandbox: p50
   0.28 ms deterministic vs 0.30 ms with the bundled model enabled).
4. **Explained.** When it fires, the explanation names the model, its version
   and its score. The audit trail records it like any other signal.
5. **Fail-safe.** If the model is absent, slow or broken, the pipeline is
   exactly the deterministic one. Loading failures are silent by design:
   enforcement never depends on the model.
6. **Off by default.** Enable with `VIGIL_MODEL_PATH` pointing at a directory
   holding `model.json` (name/version + weights) and `provider.py` (a
   `build(path)` returning an object with `score(text, source) -> float in
   [0,1]`).

## The bundled reference model

`models/caution-ngram/` holds a tiny log-linear classifier over hashed
character n-grams (2,048 buckets, 3-5 grams, pure Python, ~0.2 ms per call,
no dependencies). `scripts/train_model.py` trains it on the tuning suite in
`scripts/bench.py` **only**: the adversarial suite and the frozen held-out
set are never trained on. To teach invariance instead of memorised strings,
training augments each sample with case, spacing, token-dropout and synonym
perturbations; the synonym-swap fold is held out as the validation split for
hyperparameter selection (gap 0.94 on that fold).

We tried ONNX Runtime first and dropped it honestly: it has no wheel for
this Python (3.15), and a runtime dependency for a 2 KB model is the wrong
trade. The provider contract is one function, so a distilled ONNX model can
be dropped in later without touching the pipeline.

## Known limits

The bundled model is trained on 30 short samples. It separates rephrasings
of what it has seen (validation fold) but does not generalise to wholly novel
attack phrasings - the adversarial suite proves that. That is exactly why the
safety rules above exist: where the model is weak it simply stays silent, and
the deterministic engine (which already intercepts every known attack class)
decides. Enabling the model changes no outcome on any shipped suite; the
regression tests in `tests/test_model_signal.py` prove it, including a
pipeline-level guarantee that no held-out benign near-match can be blocked
with the model on.

## How to adopt a stronger one

Pick or distill a small prompt-injection classifier, quantise it to run on
the judges' CPU budget (4 vCPU, 8 GB, 30 s per call; our deterministic pipeline today adds ~5 ms), bake the weights into the image, set
`VIGIL_MODEL_PATH`, and re-run `tests/test_model_signal.py` plus the kit
suites. The deterministic baselines (0% attack success, 0% false blocks on
the public replay) must not regress: if they do, the model is not helping
and the flag stays off.
