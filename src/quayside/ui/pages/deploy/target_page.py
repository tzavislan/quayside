"""
Stage two: name the site, the pool, the paths and the ports this deployment is asking for.

Everything on this form is a *request*. Nothing here has been checked against the server — that is
the next stage's job — so the only judgements made are the ones a value object can make on its own:
a site name that is not empty, a port inside 1-65535, a deploy root that is a path, and an HTTPS
binding that is scoped to a host name.

That last one is not configurable and there is no control for it. A non-SNI binding on 443 seizes
the certificate for the whole address and breaks every other HTTPS site sharing it, so the form
produces SNI bindings or none; `BindingRequest` refuses the alternative anyway.

**Editing any field discards the composed request.** The wizard's Next button is enabled by the
presence of a validated `DeploymentSpec`, so a change made after "Use these settings" leaves the
operator looking at a form that no longer matches what would be deployed — until they press it
again. Silently carrying the old spec forward would deploy the site they stopped asking for.

TAGS: gui, pyside6, deployment-spec, binding, sni, host-header, app-pool, validation, layout
LINKS:
- src/quayside/controllers/deploy_controller.py — compose_spec and parse_ports, which validate this
- src/quayside/core/models/deployment.py — DeploymentSpec and BindingRequest, which refuse bad input
- src/quayside/ui/pages/deploy/wizard.py — the shell that reads can_advance
- src/quayside/ui/theme.py — severity_color, and the checkbox rule the stylesheet needs
"""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.deploy_controller import DeployController, parse_ports
from quayside.controllers.workers import describe_failure
from quayside.ui.theme import DARK, severity_color

__all__ = ["DEFAULT_PORTS", "RETENTION_RANGE", "TargetStage"]

DEFAULT_PORTS = "80"

RETENTION_RANGE = (1, 50)

# See the note in connections_page.py: the application stylesheet paints every QWidget and exempts
# only QLabel, so a checkbox in a raised panel draws its own rectangle unless it is described here.
# Every colour comes from the theme.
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


class TargetStage(QWidget):
    """
    The deployment request: which site, which pool, where on disk, and on what ports.

    `changed` fires on every edit and every composition, because both can move the wizard's Next
    button — an edit by discarding the request, and a composition by producing one.

    TAGS: gui, pyside6, deployment-spec, binding, layout
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — connects `changed` and calls `refresh`
    """

    changed = Signal()

    def __init__(self, deploy: DeployController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deployTargetStage")
        self._deploy = deploy

        self._server = QLabel()
        self._site = QLineEdit()
        self._pool = QLineEdit()
        self._root = QLineEdit()
        self._host = QLineEdit()
        self._ports = QLineEdit(DEFAULT_PORTS)
        self._https = QCheckBox("HTTPS, scoped to the host name (SNI)")
        self._thumbprint = QLineEdit()
        self._node = QLineEdit()
        self._retain = QSpinBox()
        self._accept = QPushButton("Use these settings")
        self._summary = QLabel()
        self._notice = QLabel()

        self._build_layout()
        self._connect_signals()
        self.refresh()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        One form, one action, one notice line.

        TAGS: gui, layout
        """
        fields = (
            ("targetServerLabel", self._server),
            ("targetSiteField", self._site),
            ("targetPoolField", self._pool),
            ("targetRootField", self._root),
            ("targetHostField", self._host),
            ("targetPortsField", self._ports),
            ("targetHttpsCheck", self._https),
            ("targetThumbprintField", self._thumbprint),
            ("targetNodeField", self._node),
            ("targetRetainField", self._retain),
        )
        for name, widget in fields:
            widget.setObjectName(name)

        self._site.setPlaceholderText("quayside-demo")
        self._pool.setPlaceholderText("a pool of this deployment's own")
        self._root.setPlaceholderText(r"C:\quayside\sites\demo")
        self._host.setPlaceholderText("demo.example.com")
        self._ports.setPlaceholderText("80, 8443")
        self._thumbprint.setPlaceholderText("the certificate this site's HTTPS binding uses")
        self._node.setPlaceholderText("22.20.0")
        self._https.setStyleSheet(_CHECKBOX_QSS)
        self._retain.setRange(*RETENTION_RANGE)
        self._retain.setValue(5)
        self._retain.setToolTip(
            "Older releases stay on disk so a rollback is a pointer change rather than a re-upload."
        )
        self._pool.setToolTip(
            "A pool of this deployment's own keeps a recycle site-local. Sharing one makes every "
            "recycle a server-global act for whoever else is in it."
        )
        self._server.setWordWrap(True)
        self._summary.setObjectName("targetSummary")
        self._summary.setWordWrap(True)
        self._summary.setProperty("muted", "true")
        self._notice.setObjectName("targetNotice")
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")

        form = QFormLayout()
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(9)
        form.addRow("Server", self._server)
        form.addRow("Site name", self._site)
        form.addRow("Application pool", self._pool)
        form.addRow("Deploy root", self._root)
        form.addRow("Host header", self._host)
        form.addRow("Ports", self._ports)
        form.addRow("", self._https)
        form.addRow("Certificate", self._thumbprint)
        form.addRow("Node version", self._node)
        form.addRow("Releases to retain", self._retain)

        panel = QFrame()
        panel.setObjectName("targetPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(form)

        self._accept.setObjectName("targetAcceptButton")
        self._accept.setProperty("primary", "true")
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self._accept)
        actions.addStretch(1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addWidget(panel)
        layout.addLayout(actions)
        layout.addWidget(self._summary)
        layout.addWidget(self._notice)
        layout.addStretch(1)

    def _connect_signals(self) -> None:
        """
        Wire the action, and make every edit discard the request the form last produced.

        TAGS: gui, controllers, validation
        """
        self._accept.clicked.connect(self.compose)
        for field in (self._site, self._pool, self._root, self._host, self._ports,
                      self._thumbprint, self._node):
            field.textChanged.connect(self._on_edited)
        self._https.toggled.connect(self._on_edited)
        self._retain.valueChanged.connect(self._on_edited)
        self._deploy.busy_changed.connect(lambda _busy: self.refresh())

    # ----------------------------------------------------------------------------------
    # The wizard's contract
    # ----------------------------------------------------------------------------------

    def can_advance(self) -> bool:
        """
        Whether the form has produced a validated request.

        TAGS: gui, deployment-spec, validation, approval
        """
        return self._deploy.spec is not None

    def refresh(self) -> None:
        """
        Redraw the server line, the summary, and what is currently pressable.

        TAGS: gui, presentation, ux
        """
        self._server.setText(self._deploy.app.describe_target())
        self._thumbprint.setEnabled(self._https.isChecked())
        self._accept.setEnabled(not self._deploy.is_busy)
        spec = self._deploy.spec
        if spec is None:
            self._summary.setText("Press 'Use these settings' to validate this request.")
        else:
            bindings = ", ".join(
                f"{binding.protocol} {binding.binding_information}" for binding in spec.bindings
            )
            self._summary.setText(
                f"{spec.site_name} in pool {spec.app_pool_name}, rooted at {spec.deploy_root}, "
                f"answering on {bindings or 'no binding'}; "
                f"{spec.releases_to_retain} release(s) retained."
            )
        self.changed.emit()

    def compose(self) -> bool:
        """
        Validate the form into a `DeploymentSpec`, reporting whether it was accepted.

        Every refusal comes out of the model — an empty site name, a port out of range, an HTTPS
        binding with no host header — and is shown verbatim. Re-checking the same rules here would
        be a second place for them to disagree with the objects the engine actually uses.

        TAGS: gui, deployment-spec, binding, validation, error-handling
        """
        try:
            spec = self._deploy.compose_spec(
                site_name=self._site.text(),
                app_pool_name=self._pool.text() or self._site.text(),
                deploy_root=self._root.text(),
                host_header=self._host.text(),
                ports=parse_ports(self._ports.text()),
                https=self._https.isChecked(),
                certificate_thumbprint=self._thumbprint.text(),
                node_version=self._node.text(),
                releases_to_retain=self._retain.value(),
            )
        except Exception as exc:
            self._show_notice(describe_failure(exc), "fail")
            self.refresh()
            return False
        self._show_notice(f"Requesting site '{spec.site_name}'.", "pass")
        self.refresh()
        return True

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def accept_button(self) -> QPushButton:
        """
        The button that validates the form.

        TAGS: gui, pyside6
        """
        return self._accept

    @property
    def summary(self) -> str:
        """
        The one-line description of the request the form last produced.

        TAGS: gui, presentation, summary
        """
        return self._summary.text()

    @property
    def notice(self) -> str:
        """
        The message currently shown at the foot of the form.

        TAGS: gui, presentation
        """
        return self._notice.text()

    def fill(
        self,
        *,
        site_name: str,
        app_pool_name: str = "",
        deploy_root: str,
        host_header: str = "",
        ports: str = DEFAULT_PORTS,
        node_version: str = "",
        https: bool = False,
        certificate_thumbprint: str = "",
    ) -> None:
        """
        Populate the whole form in one call.

        Exists so a caller — a saved deployment, a test — can set the form the way an operator
        would, through the same fields, rather than by reaching past it to the controller.

        TAGS: gui, deployment-spec, presentation
        """
        self._site.setText(site_name)
        self._pool.setText(app_pool_name or site_name)
        self._root.setText(deploy_root)
        self._host.setText(host_header)
        self._ports.setText(ports)
        self._node.setText(node_version)
        self._https.setChecked(https)
        self._thumbprint.setText(certificate_thumbprint)

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_edited(self, *args: object) -> None:
        """
        Discard the composed request, because the form no longer describes it.

        TAGS: gui, deployment-spec, validation, safety
        """
        del args
        self._deploy.discard_spec()
        self._show_notice("")
        self.refresh()

    def _show_notice(self, text: str, severity: str = "") -> None:
        """
        Put one line at the foot of the form, in the colour that carries its urgency.

        TAGS: gui, presentation, severity
        """
        self._notice.setText(text)
        self._notice.setStyleSheet(f"color: {severity_color(severity)};" if severity else "")
