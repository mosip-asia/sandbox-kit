# Tests that need the locked chart cache

These tests render and compile real charts, packages and retained reviews. Without that data they skip, and a normal run (`scripts/implementation/run_synthetic_tests.py`) reports them as skipped. They are kept apart so the skips are expected, not a fault.

To run them, fill the cache first, then run this folder from the checkout root:

```
python3 scripts/implementation/fetch_locked_charts.py      # public packages, no credentials; fills private/upstream-artifacts
python3 -m unittest discover -s tests/needs_cache -t tests
```

`run_synthetic_tests.py` copies the checkout without `private/`, so it cannot see the cache; run the command above directly.

Some tests also need the maintainers' retained reviews or source Git cache (`scripts/implementation/fetch_locked_sources.py`). Those stay skipped outside the maintainers' checkout.

Everything in `tests/` outside this folder runs without any cache.
