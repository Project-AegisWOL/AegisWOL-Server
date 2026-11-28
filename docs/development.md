# Development

```sh
.venv/bin/python -m pip install -r requirements-dev.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps .
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy aegiswol
.venv/bin/python -m pytest -q
.venv/bin/python -m build --no-isolation
```

Use `.venv/bin/python -m pytest -q -m 'not system'` for a fast regression run. The full Linux suite requires `nginx`, `openssl`, `libfaketime` and `/proc`; it exercises real proxy TLS, clock behaviour and single-process long polling with default timeouts. CI runs the checks on Python 3.11 and 3.14.
