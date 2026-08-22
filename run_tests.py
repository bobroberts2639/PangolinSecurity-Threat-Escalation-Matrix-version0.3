#!/usr/bin/env python3
"""Run the test suite, with or without pytest installed.

`pytest tests/` is the normal path. This script exists so the suite also runs on
a bare interpreter with only numpy and pandas -- useful on day one, before the
environment is finished, and useful in CI containers that have not been built yet.

It provides a minimal shim for the handful of pytest features the suite uses
(`approx`, `raises`, `tmp_path`). If real pytest is importable it defers to it.
"""

from __future__ import annotations

import inspect
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))


def _install_shim() -> None:
    import types

    shim = types.ModuleType("pytest")

    class _Approx:
        def __init__(self, expected, rel=None, abs=None):
            self.expected = expected
            self.rel = rel if rel is not None else 1e-6
            self.abs = abs

        def __eq__(self, other):
            if self.abs is not None:
                return abs(other - self.expected) <= self.abs
            tolerance = self.rel * max(abs(self.expected), abs(other), 1e-12)
            return abs(other - self.expected) <= tolerance

        def __repr__(self):
            return f"approx({self.expected})"

    class _Raises:
        def __init__(self, exc, match=None):
            self.exc, self.match = exc, match

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                raise AssertionError(f"DID NOT RAISE {self.exc}")
            if not issubclass(exc_type, self.exc):
                return False
            if self.match:
                import re

                if not re.search(self.match, str(exc)):
                    raise AssertionError(
                        f"pattern {self.match!r} not found in {str(exc)!r}"
                    )
            return True

    shim.approx = lambda expected, rel=None, abs=None: _Approx(expected, rel, abs)
    shim.raises = lambda exc, match=None: _Raises(exc, match)
    sys.modules["pytest"] = shim


def main() -> int:
    try:
        import pytest  # noqa: F401

        print("Using installed pytest.\n")
        import pytest as _pt

        return _pt.main([str(ROOT / "tests"), "-q"])
    except ImportError:
        print("pytest not installed; using built-in shim.\n")
        _install_shim()

    import test_harness as suite

    tests = [
        (name, obj)
        for name, obj in vars(suite).items()
        if name.startswith("test_") and callable(obj)
    ]

    passed, failed = 0, []
    for name, func in tests:
        kwargs = {}
        if "tmp_path" in inspect.signature(func).parameters:
            kwargs["tmp_path"] = Path(tempfile.mkdtemp())
        try:
            func(**kwargs)
        except Exception:
            failed.append((name, traceback.format_exc()))
            print(f"FAIL  {name}")
        else:
            passed += 1
            print(f"pass  {name}")

    print(f"\n{passed} passed, {len(failed)} failed, {len(tests)} total")
    for name, tb in failed:
        print(f"\n{'=' * 70}\nFAILED {name}\n{'=' * 70}\n{tb}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
