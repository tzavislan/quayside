"""
Package marker for the GUI suite.

This file exists so GUI test modules import as `gui.test_*` and cannot collide with same-named
modules in the other suites. It holds no code of its own — in particular it does not import
PySide6, so collecting this package is safe without the GUI extra installed.

TAGS: packaging, test-infrastructure, gui-tests, pyside6
LINKS:
- tests/gui/README.md — how these tests run headless and where screenshots land
- tests/conftest.py — sets QT_QPA_PLATFORM before any module here imports Qt
"""
