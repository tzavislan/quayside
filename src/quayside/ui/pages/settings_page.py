"""
The values a deployment starts from, the credentials on this machine, and what the tool refuses.

Two halves that look alike and are not. The top half is editable: how many releases to retain, the
Node version a new deployment pins, the connection timeouts, how long an inventory stays
trustworthy, and the theme. None of it reaches a server. These are the numbers a form is
pre-filled with, remembered between sessions in one INI beside the profile file — a deployment
that has already happened is described by its own `DeploymentSpec` and by the ownership registry,
and nothing typed here changes either.

The bottom half is the banned-operations list, rendered from `explain_rules()`, and it is
deliberately impossible to edit. `iisreset`, a W3SVC restart, a direct write to
`applicationHost.config`, a non-SNI binding on 443, `nvm use` — each of them affects every site on
a machine hosting other people's businesses, and each is refused by a code path that has no
override to expose. Showing them here as read-only rows is the point: an operator can read what
the tool will not do without reading the source, and can see that there is no switch.

Credentials are listed and never shown. A saved target either has a password in Windows Credential
Manager or it does not; this page reports which, and offers to forget one. It never reads a secret
into a widget, and there is no field here that could put one on screen.

TAGS: gui, pyside6, layout, configuration, credentials, banned-operation, safety, ux
LINKS:
- src/quayside/core/safety/banned.py — explain_rules, the refusals rendered read-only here
- src/quayside/core/credentials/store.py — the credential store this lists and forgets from
- src/quayside/core/config/profiles.py — the saved targets, and the file this sits beside
- src/quayside/controllers/inventory_controller.py — Cell and TableModel, the shapes the grid takes
- src/quayside/ui/widgets/evidence_table.py — the read-only grid the rule list is drawn in
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from PySide6.QtCore import QSettings, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.inventory_controller import STALE_AFTER, Cell, TableModel
from quayside.core.config import ProfileStore, default_profiles_path
from quayside.core.credentials import CredentialStore
from quayside.core.errors import QuaysideError
from quayside.core.models import DEFAULT_RELEASES_TO_RETAIN, ConnectionSettings
from quayside.ui.widgets.evidence_table import EvidenceTable

__all__ = [
    "BANNED_COLUMNS",
    "SETTINGS_FILENAME",
    "THEME_CHOICES",
    "InterfaceSettings",
    "SettingsPage",
    "banned_rules_table",
    "default_settings_path",
]

SETTINGS_FILENAME = "interface.ini"

BANNED_COLUMNS = ("Refused", "What it would do", "Why it is refused")

# One theme ships, and it is named rather than assumed so the control says what is applied instead
# of implying a choice that does not exist. A second entry belongs here the day `theme.py` defines
# a second `Palette`; inventing colours in this file would put the palette in two places.
THEME_CHOICES = ("Dark",)

_RETAIN_RANGE = (1, 50)
_TIMEOUT_RANGE = (1.0, 3600.0)
_RETRY_RANGE = (0, 10)
_STALENESS_RANGE = (1, 240)


def default_settings_path() -> Path:
    """
    Where interface preferences are remembered, beside the saved targets.

    `%LOCALAPPDATA%` rather than the roaming profile, matching the profile store: these values name
    a Node version and a set of timeouts for somebody else's production estate, and roaming spreads
    that around a domain by default.

    TAGS: gui, configuration, filesystem, windows, defaults
    """
    return default_profiles_path().parent / SETTINGS_FILENAME


@dataclass(frozen=True)
class InterfaceSettings:
    """
    The values a new deployment's form starts from, and how the interface is drawn.

    Every default comes from the engine — `DEFAULT_RELEASES_TO_RETAIN`, `ConnectionSettings`,
    `STALE_AFTER` — rather than being invented here, so this page cannot drift away from what the
    engine does when nobody has touched it.

    TAGS: gui, configuration, value-object, defaults
    """

    releases_to_retain: int = DEFAULT_RELEASES_TO_RETAIN
    node_version: str = ""
    connect_timeout_seconds: float = ConnectionSettings().connect_timeout_seconds
    command_timeout_seconds: float = ConnectionSettings().command_timeout_seconds
    retry_attempts: int = ConnectionSettings().retry_attempts
    staleness_minutes: int = int(STALE_AFTER.total_seconds() // 60)
    theme: str = THEME_CHOICES[0]

    @property
    def connection(self) -> ConnectionSettings:
        """
        The timeout trio as the engine's own type, which validates them.

        TAGS: gui, connection-settings, validation
        """
        return ConnectionSettings(
            connect_timeout_seconds=self.connect_timeout_seconds,
            command_timeout_seconds=self.command_timeout_seconds,
            retry_attempts=self.retry_attempts,
        )


def banned_rules_table(rules: tuple[tuple[str, str, str], ...]) -> TableModel:
    """
    Render the refusal list as a grid, with the blast radius of each one in its own column.

    Built from `explain_rules()` rather than from a copy kept here, because a hand-maintained list
    of what a tool refuses drifts within a release and then reads as authoritative anyway.

    TAGS: gui, banned-operation, safety, documentation, presentation
    """
    rows = [
        (Cell(summary), Cell(rule_id), Cell(reason, "", reason))
        for rule_id, summary, reason in rules
    ]
    note = (
        f"{len(rows)} operations this tool refuses to perform. There is no setting on this page, "
        "or anywhere else, that turns one of them off: each affects every site on the machine, "
        "and an override would turn a guarantee into a default."
    )
    return TableModel("banned", "Refused operations", BANNED_COLUMNS, tuple(rows), note,
                      "The rule list could not be read.")


class SettingsPage(QWidget):
    """
    Deployment defaults, connection timeouts, the theme, credentials, and the refusal list.

    Constructed with the session's `AppController`, per the page contract. The settings path, the
    profile store and the credential store are all injectable, which is how a test drives this page
    without reading the developer's own targets or touching their real Credential Manager.

    TAGS: gui, pyside6, layout, configuration, credentials
    LINKS:
    - src/quayside/ui/main_window.py — registers this page as the last pipeline stage
    """

    settings_saved = Signal(object)

    def __init__(
        self,
        controller: AppController,
        settings_path: Path | None = None,
        profiles: ProfileStore | None = None,
        credentials: CredentialStore | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("settingsPage")
        self._app = controller
        self._path = Path(settings_path) if settings_path is not None else default_settings_path()
        self._profiles = profiles if profiles is not None else ProfileStore()
        self._credentials = credentials if credentials is not None else CredentialStore()

        self._retain = QSpinBox()
        self._node_version = QLineEdit()
        self._connect_timeout = QDoubleSpinBox()
        self._command_timeout = QDoubleSpinBox()
        self._retries = QSpinBox()
        self._staleness = QSpinBox()
        self._theme = QComboBox()
        self._notice = QLabel()
        self._save = QPushButton("Save")
        self._restore = QPushButton("Restore defaults")
        self._credential_list = QListWidget()
        self._forget = QPushButton("Forget stored password")
        self._banned = EvidenceTable()

        self._build_layout()
        self._connect_signals()
        self.apply_settings(self.load())
        self.refresh_credentials()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Four groups in a scroll area: defaults, connection, appearance, credentials, refusals.

        TAGS: gui, layout
        """
        self._notice.setObjectName("settingsNotice")
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")
        self._notice.setText(f"Remembered in {self._path}. Nothing here changes a deployed site.")

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.addWidget(self._notice, 1)
        buttons.addWidget(self._restore)
        buttons.addWidget(self._save)
        self._save.setProperty("primary", "true")

        inner = QVBoxLayout()
        inner.setContentsMargins(0, 0, 12, 0)
        inner.setSpacing(14)
        inner.addWidget(self._build_deployment_group())
        inner.addWidget(self._build_connection_group())
        inner.addWidget(self._build_appearance_group())
        inner.addWidget(self._build_credentials_group())
        inner.addWidget(self._build_banned_group(), 1)
        inner.addLayout(buttons)

        holder = QWidget()
        holder.setLayout(inner)
        area = QScrollArea()
        area.setObjectName("settingsScroll")
        area.setWidgetResizable(True)
        area.setFrameShape(QScrollArea.Shape.NoFrame)
        area.setWidget(holder)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.addWidget(area)

    def _build_deployment_group(self) -> QGroupBox:
        """
        Retention and the pinned Node version: the two values a deployment form starts from.

        TAGS: gui, layout, retention, node, configuration
        """
        self._retain.setRange(*_RETAIN_RANGE)
        self._retain.setToolTip(
            "How many releases stay on the server. Retention never deletes the release being "
            "served or the one a rollback would fall back to, whatever this is set to."
        )
        self._node_version.setPlaceholderText("22.20.0 — blank means the server's own Node")
        self._node_version.setToolTip(
            "The version a new deployment installs side by side and pins by absolute path in the "
            "site's web.config. PATH and any nvm symlink are left alone."
        )

        box = QGroupBox("Deployment defaults")
        form = QFormLayout(box)
        form.addRow("Releases to retain", self._retain)
        form.addRow("Default Node version", self._node_version)
        return box

    def _build_connection_group(self) -> QGroupBox:
        """
        The two timeouts and the retry count, which fail differently and are set separately.

        TAGS: gui, layout, connection-settings, timeout
        """
        for spin, tip in (
            (self._connect_timeout, "A connect timeout expiring means the host or the firewall is "
                                    "wrong."),
            (self._command_timeout, "A command timeout expiring means the remote script is stuck. "
                                    "The inventory collector routinely runs for a minute."),
        ):
            spin.setRange(*_TIMEOUT_RANGE)
            spin.setDecimals(0)
            spin.setSuffix(" s")
            spin.setToolTip(tip)
        self._retries.setRange(*_RETRY_RANGE)
        self._staleness.setRange(*_STALENESS_RANGE)
        self._staleness.setSuffix(" min")
        self._staleness.setToolTip(
            "Past this, an inventory is called stale rather than merely old. A plan built from a "
            "stale picture describes a server that may no longer be shaped that way."
        )

        box = QGroupBox("Connection and freshness")
        form = QFormLayout(box)
        form.addRow("Connect timeout", self._connect_timeout)
        form.addRow("Command timeout", self._command_timeout)
        form.addRow("Retry attempts", self._retries)
        form.addRow("Snapshot goes stale after", self._staleness)
        return box

    def _build_appearance_group(self) -> QGroupBox:
        """
        The theme, named rather than assumed.

        TAGS: gui, layout, design
        """
        self._theme.addItems(THEME_CHOICES)
        self._theme.setEnabled(len(THEME_CHOICES) > 1)
        self._theme.setToolTip(
            "One theme ships. It is dark because this tool is used beside a terminal and a server "
            "console at hours nobody chose, and its contrast is checked against that."
        )
        box = QGroupBox("Appearance")
        form = QFormLayout(box)
        form.addRow("Theme", self._theme)
        return box

    def _build_credentials_group(self) -> QGroupBox:
        """
        Which saved targets have a password on file, and the button that removes one.

        The list shows a name and a yes/no. A control that could display a secret does not exist on
        this page, which is a stronger guarantee than one that merely does not use it.

        TAGS: gui, layout, credentials, keyring, security
        """
        self._credential_list.setObjectName("credentialList")
        self._credential_list.setMaximumHeight(120)
        self._forget.setObjectName("forgetCredentialButton")
        self._forget.setToolTip(
            "Removes this target's entry from Windows Credential Manager. The profile itself, and "
            "any SSH key it names by path, are untouched."
        )

        box = QGroupBox("Credentials")
        layout = QVBoxLayout(box)
        layout.addWidget(self._credential_list)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self._forget)
        layout.addLayout(row)
        return box

    def _build_banned_group(self) -> QGroupBox:
        """
        The refusal list, rendered from the engine and impossible to edit from here.

        TAGS: gui, layout, banned-operation, safety, read-only
        """
        from quayside.core.safety import explain_rules

        self._banned.setObjectName("bannedTable")
        self._banned.show_table(banned_rules_table(tuple(explain_rules())))
        box = QGroupBox("Operations this tool refuses")
        layout = QVBoxLayout(box)
        layout.addWidget(self._banned)
        return box

    def _connect_signals(self) -> None:
        """
        Wire the two buttons. Everything else is read when Save is pressed.

        TAGS: gui, navigation
        """
        self._save.clicked.connect(self.save)
        self._restore.clicked.connect(self.restore_defaults)
        self._forget.clicked.connect(self.forget_credential)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def path(self) -> Path:
        """
        The file these preferences are remembered in.

        TAGS: gui, configuration, filesystem
        """
        return self._path

    @property
    def banned_table(self) -> EvidenceTable:
        """
        The read-only grid of refused operations.

        TAGS: gui, banned-operation, presentation
        """
        return self._banned

    @property
    def credential_list(self) -> QListWidget:
        """
        One row per saved target, saying whether a password is on file for it.

        TAGS: gui, credentials, presentation
        """
        return self._credential_list

    @property
    def save_button(self) -> QPushButton:
        """
        The button that writes the preferences.

        TAGS: gui, configuration
        """
        return self._save

    def values(self) -> InterfaceSettings:
        """
        What the form currently holds.

        TAGS: gui, configuration, summary
        """
        return InterfaceSettings(
            releases_to_retain=self._retain.value(),
            node_version=self._node_version.text().strip(),
            connect_timeout_seconds=self._connect_timeout.value(),
            command_timeout_seconds=self._command_timeout.value(),
            retry_attempts=self._retries.value(),
            staleness_minutes=self._staleness.value(),
            theme=self._theme.currentText(),
        )

    def apply_settings(self, settings: InterfaceSettings) -> None:
        """
        Put a set of values into the form.

        TAGS: gui, configuration, presentation
        """
        self._retain.setValue(settings.releases_to_retain)
        self._node_version.setText(settings.node_version)
        self._connect_timeout.setValue(settings.connect_timeout_seconds)
        self._command_timeout.setValue(settings.command_timeout_seconds)
        self._retries.setValue(settings.retry_attempts)
        self._staleness.setValue(settings.staleness_minutes)
        index = self._theme.findText(settings.theme)
        self._theme.setCurrentIndex(index if index >= 0 else 0)

    # ----------------------------------------------------------------------------------
    # Persistence
    # ----------------------------------------------------------------------------------

    def _store(self) -> QSettings:
        """
        The INI these preferences live in.

        TAGS: gui, configuration, filesystem
        """
        return QSettings(str(self._path), QSettings.Format.IniFormat)

    def load(self) -> InterfaceSettings:
        """
        Read the remembered preferences, falling back to the engine's defaults per field.

        A value that will not parse falls back rather than raising. These are the numbers a form
        starts from; a corrupt one is worth ignoring, and refusing to open the page over it would
        cost an operator the settings screen they came to fix it with.

        TAGS: gui, configuration, defensive, defaults
        """
        store = self._store()
        defaults = InterfaceSettings()
        read: dict[str, object] = {}
        for name, value in asdict(defaults).items():
            raw = store.value(name, value)
            try:
                read[name] = type(value)(raw)
            except (TypeError, ValueError):
                read[name] = value
        return InterfaceSettings(**read)  # type: ignore[arg-type]

    def save(self) -> InterfaceSettings:
        """
        Write what the form holds, and announce it.

        TAGS: gui, configuration, filesystem
        """
        settings = self.values()
        store = self._store()
        for name, value in asdict(settings).items():
            store.setValue(name, value)
        store.sync()
        self._notice.setText(f"Saved to {self._path}.")
        self._app.set_status("Interface defaults saved. No server was contacted.")
        self.settings_saved.emit(settings)
        return settings

    def restore_defaults(self) -> InterfaceSettings:
        """
        Put the engine's own defaults back in the form, without writing them.

        Not written immediately on purpose: restoring and saving are two decisions, and an operator
        who pressed this to see what the defaults were has not asked to keep them.

        TAGS: gui, configuration, defaults
        """
        defaults = InterfaceSettings()
        self.apply_settings(defaults)
        self._notice.setText("Defaults restored in the form. Press Save to keep them.")
        return defaults

    # ----------------------------------------------------------------------------------
    # Credentials
    # ----------------------------------------------------------------------------------

    def refresh_credentials(self) -> None:
        """
        List every saved target and whether a password is on file for it.

        A store that cannot answer — no usable backend, a profile file that will not parse — says
        so in the list rather than showing an empty one, which would read as "no secrets stored".

        TAGS: gui, credentials, keyring, presentation, defensive
        """
        self._credential_list.clear()
        try:
            profiles = self._profiles.load()
        except QuaysideError as failure:
            self._credential_list.addItem(f"Saved targets could not be read: {failure}")
            return
        if not profiles:
            self._credential_list.addItem("No saved targets on this machine.")
            return
        for profile in profiles:
            try:
                stored = self._credentials.has_password_for(profile)
                state = "password stored" if stored else "no password stored"
            except QuaysideError as failure:
                state = f"credential store unavailable: {failure}"
            self._credential_list.addItem(f"{profile.display_name or profile.host} - {state}")

    def forget_credential(self) -> bool:
        """
        Remove the selected target's password from Windows Credential Manager.

        TAGS: gui, credentials, keyring, security
        """
        row = self._credential_list.currentRow()
        try:
            profiles = self._profiles.load()
        except QuaysideError:
            return False
        if not 0 <= row < len(profiles):
            self._app.set_status("Choose a saved target before forgetting its password.")
            return False
        profile = profiles[row]
        try:
            removed = self._credentials.forget_for(profile)
        except QuaysideError as failure:
            self._app.set_status(str(failure))
            return False
        self._app.set_status(
            f"Password for {profile.display_name or profile.host} "
            f"{'removed' if removed else 'was not stored'}."
        )
        self.refresh_credentials()
        return removed
