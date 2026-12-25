# Contributing

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -n auto
ruff check . && ruff format --check . && mypy
```

No test needs a real model, phone, or serial port. Browser and Docker tests are skipped if those are missing.

## Rules that keep SentinelLoop safe

- Every new way to run a support command must call `guardrails.refuse()` right before it runs.
- Add to `read_only.py` only exact options that cannot change anything or contact another computer. Never list what is forbidden: programs also accept shortened options. Then run `python proof/prove.py`, which needs Docker.
- Text for end users goes through `ux_formatter`. Do not show model output to them directly.
- Data that leaves the network goes through `intel_lookup`, which builds queries from checked fields only.

## Add a playbook

Add it to `config.example.yaml`. A test checks that all diagnostics and health checks are provably read-only. Set `end_user_approvable: true` only for a fix that is safe to repeat and cannot change accounts, access, or data.
