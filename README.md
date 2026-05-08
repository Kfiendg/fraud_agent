# Fraud Investigation Copilot

Day 1 scaffold for the fraud investigation MVP.

## Day 1 Commands

```powershell
py -3.11 -m uv venv
py -3.11 -m uv pip install -e .
py -3.11 -m uv lock
python scripts\seed_data.py
python scripts\smoke_test.py
```

`scripts/seed_data.py` is the source of truth for deterministic mock assets.
