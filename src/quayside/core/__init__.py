"""
The deployment engine: everything quayside does that is not a window.

`core` is the bottom of the dependency stack. It may not import PySide6, `controllers`, or `ui`
— the direction is strictly ui to controllers to core, and never back. Progress and log output
travel outward through injected callbacks (`Callable[[str], None]`) which controllers adapt into
Qt signals.

That rule is what makes the engine testable without a GUI, and it is what would let a CLI reuse
this package untouched.

TAGS: architecture, deployment-engine, package
LINKS:
- src/quayside/core/models/ — the data types every other subsystem is written against
- CODING_RULES.md — rule 4 states the layering constraint this package exists to honour
"""
