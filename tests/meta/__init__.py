"""
Package marker for the rule-enforcement suite.

This file exists so the test modules beside it import as `meta.test_*` and can reach
`conventions.py` through an ordinary package-relative import. It holds no code of its own.

TAGS: packaging, test-infrastructure, meta-tests
LINKS:
- tests/meta/conventions.py — the shared engine every module in this package imports
- tests/conftest.py — puts tests/ on sys.path so this package is importable
"""
