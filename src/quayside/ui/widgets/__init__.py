"""
Reusable views: widgets that belong to no single page and hold no business logic.

A widget earns a place here when a second page would otherwise copy it. Anything that exists for
one page belongs beside that page instead, where its assumptions are visible.

TAGS: gui, pyside6, package, re-export
LINKS:
- src/quayside/ui/widgets/README.md — what each widget here is for
- src/quayside/ui/widgets/log_pane.py — the batched, bounded output view
- src/quayside/controllers/logbus.py — produces the batches LogPane consumes
"""

from quayside.ui.widgets.log_pane import MAX_BLOCKS, LogPane

__all__ = ["MAX_BLOCKS", "LogPane"]
