"""
One definition of what a server profile is, for every screen that needs one collected.

An address, a username, a channel, two ports and a reference to a secret. That is the whole of a
`ServerProfile`, and until this widget existed it was described twice — once on the Connections
page and once in whatever came next — which is the arrangement where a field gets added to one
copy and quietly missing from the other. `ServerForm` is the fields; `ServerFormDialog` is those
fields with Save and Cancel around them, for a flow that needs a target created without the
operator leaving the step they are standing on.

**The secret never lands in a file.** Both modes write it through `ConnectionController`, which
writes it to Windows Credential Manager. The profile store holds a lookup key; the project profile
holds a server id. Neither holds the password, and `validate_secret` is consulted *before* a
profile is written so that a refused secret leaves no half-made target behind.

The two modes exist because the two screens sit at different points in a target's life. The
Connections page edits targets that already exist, so its credential row reports what is on file
and offers to change it — collecting the secret through a transient modal that no widget retains.
The dialog creates one that does not exist yet, where there is nothing to report and the operator
has the password in hand, so it takes the secret inline and stores it the moment the profile
becomes real. `inline_secret` picks between them; everything above the credential row is identical
by construction rather than by review.

**The WinRM port field is not a plain port.** `ServerProfile.winrm_port` defaults to 5985 because
that is WinRM's own default, but this tool speaks WinRM over HTTPS only, and `winrm_probe_port`
reads a stored 5985 as "not configured" and probes 5986 instead. Shown literally, the field
advertises a cleartext port the tool will never open. So the stored 5985 is displayed as
*Automatic*, on the spin box's own special value, and a line under the field says which port will
actually be probed for whatever is currently entered. The sentinel is untouched: a form left alone
still saves 5985, and every other value is stored and shown exactly as typed.

TAGS: gui, pyside6, layout, server-profile, credentials, keyring, security, secrets, validation, ux
LINKS:
- src/quayside/controllers/connection_controller.py — save_profile and store_password, the only
  ways this widget writes anything; it holds no store of its own
- src/quayside/core/models/server.py — ServerProfile, which validates what these fields collect
- src/quayside/core/transport/detect.py — winrm_probe_port, which turns a stored 5985 into a probe
  of 5986; this widget is where that substitution has to become visible
- src/quayside/core/transport/winrm_pypsrp.py — refuses port 5985 outright, which is why the form
  must not read as though cleartext were on offer
- src/quayside/core/credentials/store.py — validate_secret, consulted before a profile is saved so
  a refused secret cannot leave an orphaned target behind
- src/quayside/ui/pages/connections_page.py — the editor for targets that already exist
- src/quayside/ui/pages/setup/page.py — opens the dialog from step two of the guided flow
- src/quayside/ui/widgets/README.md — the widget contract this follows
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.connection_controller import ConnectionController
from quayside.controllers.workers import describe_failure
from quayside.core.credentials import validate_secret
from quayside.core.models import (
    DEFAULT_SSH_PORT,
    DEFAULT_WINRM_HTTP_PORT,
    DEFAULT_WINRM_HTTPS_PORT,
    ConnectionSettings,
    ServerProfile,
    TransportKind,
)
from quayside.ui.theme import DARK

__all__ = ["DIALOG_WIDTH_PX", "ServerForm", "ServerFormDialog"]

DIALOG_WIDTH_PX = 560

_PORT_RANGE = (1, 65535)

# The WinRM spin box runs from 0 so it has a value below every real port to hang QSpinBox's
# special-value text on; 0 is never stored and never shown as a number. It maps to
# DEFAULT_WINRM_HTTP_PORT on the way out, because that value is the sentinel the transport layer
# reads as "not configured" — see winrm_probe_port. Changing either end of that mapping without
# the other silently reconfigures every profile the operator never edited.
_WINRM_AUTOMATIC = 0
_WINRM_PORT_RANGE = (_WINRM_AUTOMATIC, _PORT_RANGE[1])
_WINRM_AUTOMATIC_TEXT = f"Automatic (HTTPS {DEFAULT_WINRM_HTTPS_PORT})"

# The application stylesheet paints every QWidget with the window background and exempts only
# QLabel, so a checkbox laid into a raised panel draws its own darker rectangle across the whole
# field column. Transparency alone does not fix it: any stylesheet on a QCheckBox switches Qt to
# stylesheet rendering for that widget, and the indicator then has to be described too or it is
# drawn at zero size. Colours come from the palette, so nothing here picks a hue.
#
# This rule belongs in theme.py beside the QLabel exemption. Until it is there, the widget that
# needs it carries it.
_CHECKBOX_QSS = f"""
QCheckBox {{ background: transparent; spacing: 8px; }}
QCheckBox::indicator {{
    width: 13px;
    height: 13px;
    border: 1px solid {DARK.border_strong};
    border-radius: 3px;
    background: {DARK.surface};
}}
QCheckBox::indicator:hover {{ border-color: {DARK.accent}; }}
QCheckBox::indicator:checked {{ background: {DARK.accent}; border-color: {DARK.accent}; }}
"""

_UNSAVED_CREDENTIAL_TEXT = "Save this target before storing a credential for it."


class ServerForm(QWidget):
    """
    The fields of one server profile, and the credential row that belongs to them.

    Constructed with the `ConnectionController` the containing screen already holds: the form
    reserves ids through it, asks it whether a secret is on file, and hands it the secret to
    store. It owns no store and reaches no file itself.

    Nothing here reports its own errors on screen. `notice` carries the sentence and the colour it
    should be painted, and the host decides where that line goes — a page has a notice label above
    its form, a dialog has one under its buttons, and a widget that picked one would only work in
    the screen it was written for.

    TAGS: gui, pyside6, layout, server-profile, credentials, validation
    LINKS:
    - src/quayside/ui/pages/connections_page.py — the page that lays this beside a target list
    """

    # A sentence for the host to show, and the colour to paint it. An empty colour means the
    # host's own muted default, which is what an ordinary confirmation gets.
    notice = Signal(str, str)

    def __init__(
        self,
        connection: ConnectionController,
        inline_secret: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("serverForm")
        self._connection = connection
        self._inline_secret = bool(inline_secret)
        self._current: ServerProfile | None = None

        self._display_name = QLineEdit()
        self._host = QLineEdit()
        self._username = QLineEdit()
        self._transport = QComboBox()
        self._ssh_port = QSpinBox()
        self._winrm_port = QSpinBox()
        self._winrm_hint = QLabel()
        self._key_path = QLineEdit()
        self._credential = QLabel()
        self._secret = QLineEdit()
        self._secret_caption = QLabel("Password")
        self._trust = QCheckBox("Trust an unknown host key for the next attempt")
        self._buttons: dict[str, QPushButton] = {}

        self._build_layout()
        self._trust.toggled.connect(self._connection.set_trust_on_first_use)
        self.clear_form()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The form: address, identity, channel, ports, key file, and the credential row.

        The two port fields are always shown rather than swapped in behind the transport choice.
        A profile set to `Automatic` uses both, and hiding the one that is not currently selected
        would make an operator believe a wrong value was not in play.

        TAGS: gui, layout, server-profile, transport
        """
        # Object names rather than bare widgets: the stylesheet targets them, and a headless test
        # reaches a field the same way an operator's eye does, by what it is called.
        fields = (
            ("displayNameField", self._display_name),
            ("hostField", self._host),
            ("usernameField", self._username),
            ("transportField", self._transport),
            ("sshPortField", self._ssh_port),
            ("winrmPortField", self._winrm_port),
            ("winrmPortHint", self._winrm_hint),
            ("keyPathField", self._key_path),
            ("credentialLabel", self._credential),
            ("secretField", self._secret),
            ("trustHostKeyCheck", self._trust),
        )
        for name, widget in fields:
            widget.setObjectName(name)
        self._trust.setStyleSheet(_CHECKBOX_QSS)

        for kind in TransportKind:
            self._transport.addItem(kind.label, kind)
        self._ssh_port.setRange(*_PORT_RANGE)
        self._winrm_port.setRange(*_WINRM_PORT_RANGE)
        self._winrm_port.setSpecialValueText(_WINRM_AUTOMATIC_TEXT)
        self._winrm_port.valueChanged.connect(lambda _value: self._sync_winrm_hint())
        self._winrm_hint.setWordWrap(True)
        self._winrm_hint.setProperty("muted", "true")
        self._sync_winrm_hint()
        self._host.setPlaceholderText("web-01.example.com")
        self._username.setPlaceholderText("deploy")
        self._key_path.setPlaceholderText("no key file - authenticate with a stored password")

        key_row = QHBoxLayout()
        key_row.setSpacing(8)
        key_row.addWidget(self._key_path, 1)
        key_row.addWidget(self._button("browse", "Browse...", self._on_browse_key))

        form = QFormLayout(self)
        form.setContentsMargins(0, 0, 0, 0)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(9)
        form.addRow("Display name", self._display_name)
        form.addRow("Host", self._host)
        form.addRow("Username", self._username)
        form.addRow("Transport", self._transport)
        form.addRow("SSH port", self._ssh_port)
        form.addRow("WinRM port", self._winrm_port)
        form.addRow("", self._winrm_hint)
        form.addRow("SSH key file", key_row)
        if self._inline_secret:
            form.addRow(self._secret_caption, self._build_secret_field())
        else:
            form.addRow("Credential", self._build_credential_row())
        form.addRow("", self._trust)

    def _build_credential_row(self) -> QHBoxLayout:
        """
        What is on file for an existing target, and the two actions that change it.

        TAGS: gui, layout, credentials, keyring
        """
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self._credential, 1)
        row.addWidget(self._button("store", "Store...", self._on_store_secret))
        row.addWidget(self._button("forget", "Forget", self._on_forget_secret))
        return row

    def _build_secret_field(self) -> QWidget:
        """
        A masked field for a target being created, with a line saying where the value goes.

        The field exists only while the dialog does, and `ServerFormDialog` clears it on the way
        out. It is the one place in the interface a secret is held in a widget, and it is held
        because the alternative — save the target, then ask for the password in a second modal —
        is the two-step detour this whole widget exists to remove.

        TAGS: gui, layout, credentials, secrets, security
        """
        self._secret.setEchoMode(QLineEdit.EchoMode.Password)
        self._secret.setPlaceholderText("leave empty to add the password later")
        self._key_path.textChanged.connect(lambda _text: self._sync_secret_caption())

        hint = QLabel(
            "Written to Windows Credential Manager under this target's own key - never to the "
            "profile file, and never to the project you are setting up."
        )
        hint.setObjectName("secretHint")
        hint.setWordWrap(True)
        hint.setProperty("muted", "true")

        holder = QWidget()
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        layout.addWidget(self._secret)
        layout.addWidget(hint)
        return holder

    def _button(self, key: str, text: str, slot: Callable[[], None]) -> QPushButton:
        """
        Build one of the form's own buttons, register it by key, and wire it to its slot.

        Registration is what lets `set_busy` disable every one of them from a single place,
        rather than from a list that a later button forgets to join.

        TAGS: gui, layout, factory
        """
        button = QPushButton(text)
        button.setObjectName(f"{key}Button")
        button.clicked.connect(slot)
        self._buttons[key] = button
        return button

    # ----------------------------------------------------------------------------------
    # What a host and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def current_profile(self) -> ServerProfile | None:
        """
        The profile the form was last populated from, saved or not.

        TAGS: gui, server-profile
        """
        return self._current

    @property
    def secret(self) -> str:
        """
        Whatever is in the inline secret field, or an empty string when there is no such field.

        TAGS: gui, credentials, secrets
        """
        return self._secret.text() if self._inline_secret else ""

    def button(self, key: str) -> QPushButton | None:
        """
        One of the form's own buttons by key — browse, store, forget — or None.

        `store` and `forget` exist only in the credential-row mode, so a host that asks for one
        in inline mode gets None rather than a KeyError it would have to guard.

        TAGS: gui, lookup
        """
        return self._buttons.get(key)

    def show_profile(self, profile: ServerProfile) -> None:
        """
        Populate the form from a profile and refresh what is said about its credential.

        TAGS: gui, server-profile, presentation
        """
        self._current = profile
        self._display_name.setText(profile.display_name)
        self._host.setText(profile.host)
        self._username.setText(profile.username)
        index = self._transport.findData(profile.transport)
        self._transport.setCurrentIndex(max(index, 0))
        self._ssh_port.setValue(profile.ssh_port)
        self._winrm_port.setValue(_winrm_field_value(profile.winrm_port))
        self._key_path.setText(str(profile.ssh_key_path) if profile.ssh_key_path else "")
        self.refresh_credential(profile)

    def clear_form(self, display_name: str = "New server") -> None:
        """
        Empty the form for a target that does not exist yet, reserving an id for it.

        Deliberately not a `ServerProfile` with blank fields: the model refuses an empty host, and
        a value object that can exist in an invalid state is one every consumer has to re-check. A
        draft is a form plus a reserved id, and it becomes a profile when it is saved.

        TAGS: gui, server-profile, validation
        """
        self._current = None
        self._display_name.setText(display_name)
        self._host.clear()
        self._username.clear()
        self._transport.setCurrentIndex(max(self._transport.findData(TransportKind.AUTO), 0))
        self._ssh_port.setValue(DEFAULT_SSH_PORT)
        self._winrm_port.setValue(_WINRM_AUTOMATIC)
        self._key_path.clear()
        self._credential.setText(_UNSAVED_CREDENTIAL_TEXT)
        self._sync_secret_caption()
        self.set_busy(self._connection.busy)

    def clear_secret(self) -> None:
        """
        Drop whatever is in the inline secret field.

        Called by the dialog on the way out, in both directions. A cancelled dialog is destroyed
        anyway, but the field is the only widget in the application that ever holds a plaintext
        secret and leaving that to the garbage collector is not a thing to leave to it.

        TAGS: gui, credentials, secrets, security
        """
        self._secret.clear()

    def form_profile(self) -> ServerProfile:
        """
        Build a `ServerProfile` from the current field values.

        Validation belongs to the model, not to this method: an empty host or an out-of-range port
        raises out of `ServerProfile.__post_init__`, and every caller here turns that into the
        notice line. Checking it twice would be two places for the rules to disagree.

        A saved target keeps the id it already has, whatever its display name is edited to: the id
        links the profile to its journal entries and its cached snapshot, and renaming a server
        must not orphan either. A draft derives one from the name being typed.

        TAGS: gui, server-profile, validation, naming
        """
        base = self._current
        key_text = self._key_path.text().strip()
        display = self._display_name.text().strip()
        return ServerProfile(
            id=base.id if base is not None else self._connection.next_profile_id(display),
            display_name=display,
            host=self._host.text().strip(),
            username=self._username.text().strip(),
            ssh_port=self._ssh_port.value(),
            winrm_port=_winrm_stored_port(self._winrm_port.value()),
            transport=self._transport.currentData() or TransportKind.AUTO,
            ssh_key_path=Path(key_text) if key_text else None,
            use_stored_credential=base.use_stored_credential if base is not None else True,
            credential_key=base.credential_key if base is not None else None,
            connection=base.connection if base is not None else ConnectionSettings(),
        )

    def store_secret(self, secret: str) -> bool:
        """
        Store a secret for the profile on screen, reporting whether it was written.

        Separate from the button so a test can exercise the path without a modal, and so the
        refusals in the credential store — an empty value, key material, an over-long blob — are
        reported through the same notice line as everything else.

        TAGS: gui, credentials, keyring, security
        """
        profile = self._current
        if profile is None:
            self.notice.emit(_UNSAVED_CREDENTIAL_TEXT, DARK.warn)
            return False
        if not profile.use_stored_credential:
            self.notice.emit(
                f"'{profile.display_name or profile.id}' does not authenticate with a stored "
                "credential, so there is nowhere for this to go.",
                DARK.warn,
            )
            return False
        try:
            self._connection.store_password(profile, secret)
        except Exception as exc:
            self.notice.emit(describe_failure(exc), DARK.fail)
            return False
        self.refresh_credential(profile)
        self.notice.emit(f"Stored a credential for '{profile.display_name or profile.id}'.", "")
        return True

    def set_busy(self, busy: bool) -> None:
        """
        Disable the form's own buttons while an attempt is in flight, and restore them after.

        Restoring is conditional rather than blanket: `store` and `forget` mean nothing for a
        target that is not saved or does not use a stored credential, and switching them back on
        after an unrelated event would offer an action that cannot work.

        TAGS: gui, execution, ux, credentials
        """
        usable = self._current is not None and self._current.use_stored_credential
        for key, button in self._buttons.items():
            button.setEnabled(not busy and (usable if key in ("store", "forget") else True))

    def refresh_credential(self, profile: ServerProfile) -> None:
        """
        Say whether a secret is on file for this target, and what kind it would be.

        A profile that does not authenticate with a stored credential is not looked up at all.
        That is what keeps the modelled estate — which authenticates against nothing — from
        reaching into the machine's real Credential Manager during a screenshot or a widget test.

        TAGS: gui, credentials, keyring, presentation, security
        """
        self._sync_secret_caption()
        if self._inline_secret:
            return

        usable = profile.use_stored_credential
        self.set_busy(self._connection.busy)
        if not usable:
            self._credential.setText("This target does not use a stored credential.")
            return

        noun = "key passphrase" if profile.uses_key_authentication else "password"
        stored = self._connection.has_password(profile)
        self._credential.setText(f"A {noun} is stored." if stored else f"No {noun} is stored.")
        self._buttons["store"].setText(f"Store {noun}...")

    # ----------------------------------------------------------------------------------
    # Slots and helpers
    # ----------------------------------------------------------------------------------

    def _on_browse_key(self) -> None:
        """
        Choose an SSH private key file by path.

        The path is stored and the file is never read here. A key is referenced by path precisely
        because it cannot go into the credential store, and reading one into the interface would
        be the first step towards putting it somewhere it must not be.

        TAGS: gui, ssh, credentials, security, filesystem
        """
        start = self._key_path.text().strip() or str(Path.home() / ".ssh")
        chosen, _ = QFileDialog.getOpenFileName(self, "Select an SSH private key", start)
        if chosen:
            self._key_path.setText(str(Path(chosen)))

    def _on_store_secret(self) -> None:
        """
        Collect a secret in a masked modal and hand it to the credential store.

        TAGS: gui, credentials, keyring, security
        """
        profile = self._current
        if profile is None:
            return
        secret, accepted = QInputDialog.getText(
            self,
            _secret_label(profile),
            _secret_prompt(profile),
            QLineEdit.EchoMode.Password,
        )
        if accepted:
            self.store_secret(secret)

    def _on_forget_secret(self) -> None:
        """
        Remove this target's stored secret from Credential Manager.

        TAGS: gui, credentials, keyring
        """
        profile = self._current
        if profile is None:
            return
        try:
            removed = self._connection.forget_password(profile)
        except Exception as exc:
            self.notice.emit(describe_failure(exc), DARK.fail)
            return
        self.refresh_credential(profile)
        self.notice.emit("Removed the stored credential." if removed else "None was stored.", "")

    def _sync_winrm_hint(self) -> None:
        """
        Say which port the value currently in the WinRM field will actually be probed on.

        The field and the probe disagree for two of the four cases an operator can produce, and
        neither disagreement is visible from the number alone: the automatic state stores 5985 but
        probes 5986, and an explicitly typed 5985 does the same thing. Naming the probed port for
        every case is what stops "5985" being read as "this session runs over cleartext".

        TAGS: gui, winrm, transport, presentation, ux
        """
        self._winrm_hint.setText(_winrm_hint_text(self._winrm_port.value()))

    def _sync_secret_caption(self) -> None:
        """
        Name the inline secret for what it will actually be used as.

        A profile with a key file authenticates with the key, and the stored secret is that key's
        passphrase rather than a login password. Labelling both "Password" is how an operator ends
        up typing their account password into an entry that is only ever offered to a key.

        TAGS: gui, credentials, ssh, presentation
        """
        if not self._inline_secret:
            return
        self._secret_caption.setText(
            "Key passphrase" if self._key_path.text().strip() else "Password"
        )


class ServerFormDialog(QDialog):
    """
    Create one server profile in place, for a flow that must not send the operator elsewhere.

    Save writes the profile through `ConnectionController.save_profile` and, when a secret was
    typed, writes that through `store_password` into Windows Credential Manager. Cancel writes
    nothing at all: `profile` stays None, no file is touched, and no credential entry is made.

    The order inside `save` is deliberate — the secret is validated before the profile is written,
    so a refused password cannot leave a target behind that the operator did not knowingly create.

    TAGS: gui, pyside6, server-profile, credentials, keyring, security, ux
    LINKS:
    - src/quayside/ui/pages/setup/page.py — step two opens this and selects what it returns
    """

    def __init__(
        self,
        connection: ConnectionController,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("serverFormDialog")
        self.setWindowTitle("Add a server")
        self.setModal(True)
        self.setMinimumWidth(DIALOG_WIDTH_PX)

        self._connection = connection
        self._saved: ServerProfile | None = None

        self._form = ServerForm(connection, inline_secret=True)
        self._form.notice.connect(self._show_notice)

        self._notice = QLabel()
        self._notice.setObjectName("serverFormNotice")
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")

        self._buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Save
        )
        self._buttons.setObjectName("serverFormButtons")
        save = self._buttons.button(QDialogButtonBox.StandardButton.Save)
        save.setObjectName("serverFormSaveButton")
        save.setProperty("primary", "true")
        self._buttons.button(QDialogButtonBox.StandardButton.Cancel).setObjectName(
            "serverFormCancelButton"
        )
        self._buttons.accepted.connect(self.save)
        self._buttons.rejected.connect(self.cancel)

        self._build_layout()

    def _build_layout(self) -> None:
        """
        An explanation, the fields in a panel, then the notice line above the buttons.

        The explanation is first and short. This dialog opens over a flow that has been teaching
        one concept per screen, and arriving at a bare form would break that rhythm at exactly the
        step where a first-time operator has the least idea what is being asked for.

        TAGS: gui, layout, ux
        """
        heading = QLabel(
            "A server profile is an address, a username, and a reference to a secret. The "
            "password goes to Windows Credential Manager; this file keeps only the reference."
        )
        heading.setObjectName("serverFormHeading")
        heading.setWordWrap(True)

        panel = QFrame()
        panel.setObjectName("serverFormPanel")
        panel.setProperty("panel", "true")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 16, 18, 16)
        panel_layout.addWidget(self._form)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        layout.addWidget(heading)
        layout.addWidget(panel)
        layout.addWidget(self._notice)
        layout.addWidget(self._buttons)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def form(self) -> ServerForm:
        """
        The fields this dialog wraps.

        TAGS: gui, server-profile
        """
        return self._form

    @property
    def profile(self) -> ServerProfile | None:
        """
        The profile this dialog saved, or None while nothing has been saved.

        TAGS: gui, server-profile
        """
        return self._saved

    @property
    def notice(self) -> str:
        """
        The message currently shown above the buttons, or an empty string.

        TAGS: gui, presentation
        """
        return self._notice.text()

    def set_value(self, key: str, value: str) -> None:
        """
        Fill one text field by the object name it carries, for a caller driving this headlessly.

        Only the text fields, deliberately. The transport and the ports are chosen from controls
        with their own valid ranges, and a string setter over those would be a second, weaker
        validator sitting in front of the model's.

        TAGS: gui, server-profile, lookup
        """
        field = self._form.findChild(QLineEdit, key)
        if field is not None:
            field.setText(value)

    def save(self) -> bool:
        """
        Write the profile, then its secret, reporting whether the dialog is finished.

        Three things can refuse, and each is reported in place rather than closing the dialog on a
        half-done job: a field the model will not accept, a secret the credential store will not
        hold, and a failure writing either one. The secret is checked first — a refused password
        must not leave a saved target behind, because the operator would then be looking at a list
        entry they never agreed to create.

        TAGS: gui, server-profile, credentials, keyring, validation, security
        """
        secret = self._form.secret
        if secret:
            try:
                validate_secret(secret)
            except Exception as exc:
                self._show_notice(describe_failure(exc), DARK.fail)
                return False

        try:
            profile = self._form.form_profile()
            self._connection.save_profile(profile)
        except Exception as exc:
            self._show_notice(describe_failure(exc), DARK.fail)
            return False

        self._form.show_profile(profile)
        if secret and not self._form.store_secret(secret):
            return False

        self._saved = profile
        self._form.clear_secret()
        self.accept()
        return True

    def cancel(self) -> None:
        """
        Close without creating anything.

        TAGS: gui, server-profile, ux
        """
        self._form.clear_secret()
        self.reject()

    def _show_notice(self, text: str, color: str = "") -> None:
        """
        Put one line above the buttons, in the given colour or the muted default.

        TAGS: gui, presentation
        """
        self._notice.setText(text)
        self._notice.setStyleSheet(f"color: {color};" if color else "")


def _winrm_field_value(port: int) -> int:
    """
    The spin box value that represents a stored WinRM port.

    TAGS: gui, winrm, server-profile, presentation
    """
    return _WINRM_AUTOMATIC if port == DEFAULT_WINRM_HTTP_PORT else port


def _winrm_stored_port(value: int) -> int:
    """
    The WinRM port a spin box value is saved as.

    Automatic saves the 5985 sentinel rather than 5986, so a profile the operator never touched
    round-trips to exactly the bytes it had before. Writing 5986 here would look equivalent and is
    not: it converts every untouched profile from "not configured" into an explicit choice, which
    is a change `winrm_probe_port` can no longer distinguish.

    TAGS: gui, winrm, server-profile, defaults
    """
    return DEFAULT_WINRM_HTTP_PORT if value == _WINRM_AUTOMATIC else value


def _winrm_hint_text(value: int) -> str:
    """
    One line naming the port that will be probed for a given field value.

    TAGS: gui, winrm, transport, presentation, ux
    """
    if value == _WINRM_AUTOMATIC:
        return (
            f"No explicit port. WinRM is probed on {DEFAULT_WINRM_HTTPS_PORT}, the HTTPS "
            f"listener - quayside has no cleartext path and never connects on "
            f"{DEFAULT_WINRM_HTTP_PORT}."
        )
    if value == DEFAULT_WINRM_HTTPS_PORT:
        return f"{DEFAULT_WINRM_HTTPS_PORT} is the HTTPS listener - what Automatic probes."
    if value == DEFAULT_WINRM_HTTP_PORT:
        return (
            f"{DEFAULT_WINRM_HTTP_PORT} is the cleartext listener. Quayside speaks WinRM over "
            f"HTTPS only, so it will probe {DEFAULT_WINRM_HTTPS_PORT} instead."
        )
    return (
        f"WinRM is probed on {value}, which must be an HTTPS listener - quayside has no "
        f"cleartext path."
    )


def _secret_label(profile: ServerProfile) -> str:
    """
    The title of the secret modal, naming which secret it is asking for.

    TAGS: gui, credentials, presentation
    """
    return "SSH key passphrase" if profile.uses_key_authentication else "Password"


def _secret_prompt(profile: ServerProfile) -> str:
    """
    The prompt inside the secret modal, naming where the value is going.

    TAGS: gui, credentials, presentation, security
    """
    subject = "key passphrase" if profile.uses_key_authentication else "password"
    return (
        f"The {subject} for {profile.username or 'this target'}@{profile.host or profile.id}.\n"
        "It is written to Windows Credential Manager, never to the profile file."
    )
