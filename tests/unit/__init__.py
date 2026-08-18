"""
Package marker for the unit suite.

This file exists so unit test modules import as `unit.test_*` and cannot collide with
same-named modules in the other suites. It holds no code of its own.

TAGS: packaging, test-infrastructure, unit-tests
LINKS:
- tests/unit/README.md — what belongs in this suite and what does not
- tests/conftest.py — the fixtures available to every module here
"""
