# Contributing

1. Create a focused branch from `main`.
2. Install dependencies with `pip install -r requirements.txt pytest`.
3. Run `pytest -q` before opening a pull request.
4. Add or update tests for behavior changes.
5. Keep payloads non-destructive and document any new network behavior.

New exploitation patterns go in `modules/` as standalone modules. Pull requests
should explain the security rationale, expected false-positive behavior, and
how the change was tested.
