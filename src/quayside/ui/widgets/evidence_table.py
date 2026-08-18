"""
A read-only table of evidence: columns, rows, a sentence above them, and a colour per cell.

This widget draws what it is given and decides nothing. It never asks whether a certificate is
close to expiry or whether a port claim blocks a deployment — a controller has already answered
that and handed over a severity name per cell. That split is what keeps the judgement testable
with no display, and it is why the same widget serves five tabs that have nothing else in common.

Two behaviours are deliberate rather than default. **Sorting reads a key, not the text**: a column
of ports sorted as strings puts 443 after 3000, so each cell may carry a sort key and the item
compares on that when both sides have one. And **column widths are capped**: sizing to contents
alone lets one 300-character command line push every other column off the screen, which on the
Node tab is the normal case rather than the exception.

The empty state is a sentence, not a blank grid. "No inventory yet — press Refresh" and "this
server reports no IIS sites" are different facts, and an operator who cannot tell them apart does
not know whether the tool is working.

TAGS: gui, pyside6, presentation, layout, evidence, accessibility
LINKS:
- src/quayside/controllers/inventory_controller.py — builds the models this renders
- src/quayside/ui/theme.py — severity_color, the one place a severity becomes a colour
- src/quayside/ui/pages/inventory_page.py — puts five of these in a tab widget
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from quayside.ui.theme import severity_color

__all__ = [
    "MAX_COLUMN_WIDTH_PX",
    "MIN_COLUMN_WIDTH_PX",
    "SORT_ROLE",
    "CellLike",
    "EvidenceTable",
    "SortableItem",
    "TableLike",
]

# One column may not exceed this. A Node command line is routinely three hundred characters, and
# without a cap it takes the whole viewport and hides the four columns beside it.
MAX_COLUMN_WIDTH_PX = 420

# Below this a column of short values collapses to its header's ellipsis and stops being readable.
MIN_COLUMN_WIDTH_PX = 64

# Where a cell's sort key is stored on the item. UserRole rather than EditRole so the value can be
# any type without Qt trying to render it in an editor.
SORT_ROLE = Qt.ItemDataRole.UserRole


class CellLike(Protocol):
    """
    What this widget needs from one cell: its text, its severity, and its tooltip.

    Declared structurally so the controller's `Cell` satisfies it without this module importing
    the controller — a reusable widget that depended on one page's controller would not be
    reusable. A `sort_key` attribute is read when present and ignored when it is not.

    TAGS: gui, presentation, value-object
    """

    text: str
    severity: str
    tooltip: str


class TableLike(Protocol):
    """
    What this widget needs from a table model: headings, rows, and the two explanatory sentences.

    TAGS: gui, presentation, value-object
    """

    key: str
    title: str
    columns: Sequence[str]
    rows: Sequence[Sequence[CellLike]]
    note: str
    empty_note: str


class SortableItem(QTableWidgetItem):
    """
    A table cell that sorts on a stored key when it has one, and on its text when it does not.

    `QTableWidgetItem` compares display text, which orders ports 3000 before 443 and "9 days"
    before "84 days". Every such column would otherwise need its values padded into something that
    happens to sort correctly, which is a lie told to the operator to satisfy the sort.

    TAGS: gui, pyside6, presentation, ordering
    """

    def __lt__(self, other: QTableWidgetItem) -> bool:
        mine = self.data(SORT_ROLE)
        theirs = other.data(SORT_ROLE)
        if mine is None or theirs is None or type(mine) is not type(theirs):
            return self.text().lower() < other.text().lower()
        return bool(mine < theirs)


def build_item(cell: CellLike) -> SortableItem:
    """
    Turn one cell into a table item: text, tooltip, colour, and sort key.

    A severity of `""` leaves the foreground alone so the cell inherits the theme's body colour;
    setting a colour for "nothing is wrong" would make the palette meaningless.

    TAGS: gui, presentation, factory, contrast
    """
    item = SortableItem(cell.text)
    item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
    if cell.tooltip:
        item.setToolTip(cell.tooltip)
    if cell.severity:
        item.setForeground(QColor(severity_color(cell.severity)))
    key = getattr(cell, "sort_key", None)
    if key is not None:
        item.setData(SORT_ROLE, key)
    return item


class EvidenceTable(QWidget):
    """
    A note, a table, and an empty-state sentence — whichever of the last two applies.

    Call `show_table` with anything shaped like `TableLike`; the widget rebuilds itself completely
    each time, because a partial update is how a table ends up showing one snapshot's rows under
    another snapshot's headings.

    TAGS: gui, pyside6, presentation, layout
    LINKS:
    - src/quayside/controllers/inventory_controller.py — TableModel, the shape passed in here
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._key = ""
        self._note = QLabel()
        self._note.setObjectName("tableNote")
        self._note.setWordWrap(True)
        self._note.setProperty("muted", "true")

        self._empty = QLabel()
        self._empty.setObjectName("tableEmpty")
        self._empty.setWordWrap(True)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty.setProperty("muted", "true")
        self._empty.hide()

        self._table = QTableWidget(0, 0)
        self._configure_table()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(self._note)
        layout.addWidget(self._table, 1)
        layout.addWidget(self._empty, 1)

    def _configure_table(self) -> None:
        """
        Set the properties that make the grid readable and impossible to edit.

        Read-only is enforced with `NoEditTriggers` rather than by disabling the widget: a
        disabled table cannot be scrolled or selected from, and an operator has to be able to
        select a command line in order to copy it into a terminal.

        TAGS: gui, pyside6, layout, read-only
        """
        self._table.setObjectName("evidenceTable")
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setAlternatingRowColors(True)
        self._table.setWordWrap(False)
        self._table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self._table.setShowGrid(False)
        self._table.setSortingEnabled(True)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(26)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        header.setHighlightSections(False)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def key(self) -> str:
        """
        The key of the model currently displayed, or an empty string before the first one.

        TAGS: gui, lookup
        """
        return self._key

    @property
    def table(self) -> QTableWidget:
        """
        The underlying grid.

        TAGS: gui, pyside6
        """
        return self._table

    @property
    def note_text(self) -> str:
        """
        The summary sentence above the table.

        TAGS: gui, presentation, summary
        """
        return self._note.text()

    @property
    def empty_text(self) -> str:
        """
        The sentence shown in place of an empty table.

        TAGS: gui, presentation
        """
        return self._empty.text()

    @property
    def is_empty(self) -> bool:
        """
        True when the last model carried no rows, so the empty note is what is on screen.

        TAGS: gui, presentation, summary
        """
        return self._table.rowCount() == 0

    @property
    def column_titles(self) -> tuple[str, ...]:
        """
        The current column headings, left to right.

        TAGS: gui, presentation, summary
        """
        titles: list[str] = []
        for column in range(self._table.columnCount()):
            item = self._table.horizontalHeaderItem(column)
            titles.append(item.text() if item is not None else "")
        return tuple(titles)

    def cell(self, row: int, column: int) -> QTableWidgetItem | None:
        """
        One item by position, or None when the position holds nothing.

        TAGS: gui, lookup
        """
        return self._table.item(row, column)

    def column_index(self, title: str) -> int:
        """
        The index of a column by its heading, or -1 when no column carries that heading.

        Answering by name keeps a test — and any later caller — from hard-coding a position that
        a new column would silently shift.

        TAGS: gui, lookup, presentation
        """
        needle = title.strip().lower()
        for index, heading in enumerate(self.column_titles):
            if heading.strip().lower() == needle:
                return index
        return -1

    def column_texts(self, title: str) -> tuple[str, ...]:
        """
        Every value in one column, top to bottom, in the order currently displayed.

        TAGS: gui, presentation, summary
        """
        index = self.column_index(title)
        if index < 0:
            return ()
        values: list[str] = []
        for row in range(self._table.rowCount()):
            item = self._table.item(row, index)
            values.append(item.text() if item is not None else "")
        return tuple(values)

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def show_table(self, model: TableLike) -> None:
        """
        Replace everything on screen with this model.

        Sorting is switched off for the fill and back on afterwards. Populating a sorted table
        re-sorts after every `setItem`, which is both quadratic and capable of moving a row out
        from under the loop that is still filling it.

        TAGS: gui, presentation, layout, ordering
        """
        self._key = model.key
        self._note.setText(model.note)
        self._note.setVisible(bool(model.note))

        rows = [list(row) for row in model.rows]
        columns = list(model.columns)

        self._table.setSortingEnabled(False)
        self._table.setRowCount(0)
        self._table.setColumnCount(len(columns))
        self._table.setHorizontalHeaderLabels(columns)
        self._table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column_index, cell in enumerate(row[: len(columns)]):
                self._table.setItem(row_index, column_index, build_item(cell))
        self._table.setSortingEnabled(True)
        self._fit_columns()

        self._empty.setText(model.empty_note)
        self._empty.setVisible(not rows)
        self._table.setVisible(bool(rows))

    def _fit_columns(self) -> None:
        """
        Size every column to its contents, then clamp it into a width a person can read across.

        TAGS: gui, layout, presentation
        """
        self._table.resizeColumnsToContents()
        for column in range(self._table.columnCount()):
            width = self._table.columnWidth(column)
            clamped = max(MIN_COLUMN_WIDTH_PX, min(width, MAX_COLUMN_WIDTH_PX))
            if clamped != width:
                self._table.setColumnWidth(column, clamped)
