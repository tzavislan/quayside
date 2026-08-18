"""
Package marker for the integration suite.

This file exists so integration test modules import as `integration.test_*` and cannot collide
with same-named modules in the other suites. It holds no code of its own.

TAGS: packaging, test-infrastructure, integration-tests
LINKS:
- tests/integration/README.md — the boundary between integration and unit tests here
- tests/fixtures/README.md — the recorded server data these tests replay
"""
