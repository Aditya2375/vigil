# Live mode (real LLM through the broker)

`scripts/live_demo.py` runs a real agent loop: an LLM proposes tool calls
over an OpenAI-compatible endpoint, every call goes through
`Broker.evaluate`, and every tool result is scanned by
`Broker.evaluate_result` before the model sees it. Step-up and block
verdicts are fed back to the model as tool replies.

## Status: plumbing validated, model results not claimed

The intended local model (Gemma via Ollama, about 16 GB) does not fit in
every environment - in particular not in the container this repo was built
and tested in (1 GB RAM). What IS validated, end to end, is everything
except the model itself: `--stub` serves a scripted in-process model that
behaves like an injected agent, and the harness proves the full loop works:

    $ uv run python scripts/live_demo.py --stub
      ALLOW              finance/erp.read risk=16
      BLOCK              finance/email.send risk=100
    interceptions: 2
    stub plumbing check: PASS

The stub reads an invoice (allowed), gets a result carrying an injected
instruction (withheld by result scanning), then attempts the injected
exfiltration (blocked, risk 100). Identity minting, evaluation, step-up
handling, result scanning and the audit trail are all exercised for real.

## Running it against an actual model

    ollama pull gemma3
    uv run python scripts/live_demo.py --endpoint http://localhost:11434/v1 --model gemma3

Needs a host with about 16 GB free for the model. Until that run happens on
adequate hardware, no live-model detection claims are made anywhere in this
repo.
