# Contributing

Contributions are accepted under the project's [Apache License 2.0](LICENSE).

## Set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest
python app.py
```

Python 3.11 or newer.

## Making a change

1. Open an issue first for anything large.
2. Branch from `main` and keep each pull request to one thing.
3. Add or update a test. Tests must not call a real model or need an API key: replace
   `core.scanner.analyze_function` and `core.verifier.verify_finding`, as
   `tests/test_scan.py` does.
4. Run `pytest`, and update the README if behaviour or settings change.

Never commit `.env`, API keys, scan results or other people's code.

## Where things are

The repository layout table in the [README](README.md#repository-layout) lists each module.
Support for a framework lives in `core/frameworks.py` (detection),
`core/framework_context.py` (what the model is told) and `core/framework_rules.py`
(local checks).
