"""
The eight steps of the guided setup: what each one teaches, what it asks, and when it says no.

This module is the flow's script. `page.py` knows how to draw a step, move between steps and hand
the answers to a controller; it does not know what any step is about. Keeping the two apart is
what makes the copy reviewable — the sentences an operator actually reads are all in one file, in
reading order, next to the field each one exists to explain.

**The copy assumes a reader who has never done this.** Every other form in the application assumes
you know what a host header is. This one does not, and the explanations are written to leave
somebody understanding *why* IIS behaves the way it does rather than merely which box to fill in.
That understanding is the point: the gate confirmations later in the pipeline are only meaningful
to an operator who knows what they are confirming, and an operator who typed a site name without
knowing what an application pool is will read a gate as an obstacle.

**Refusals are sentences, not codes.** `blocking_problem` returns the words shown beside a Next
button that will not move, and each one names the thing to do next rather than the rule that was
broken. "deploy_root must be absolute" describes the validator; "the deploy root is a path on the
server, not on this machine" describes the mistake.

**A warning is not a refusal.** Only four steps can block, and they block on inputs that cannot
mean anything — an empty site name, a folder that is not there, a port that is not a number. A
project missing `output: "standalone"`, a site name already taken on the far side, an HTTPS binding
with no certificate yet: those are warnings. They are all fixed somewhere other than this screen,
and a flow that refuses to finish until a stranger's server changes is a flow nobody completes.

TAGS: gui, ux, documentation, deployment, project, host-header, binding, ownership-registry
LINKS:
- src/quayside/ui/pages/setup/page.py — the flow that renders these and enforces the refusals
- src/quayside/ui/widgets/explainer.py — the panel each step's copy is poured into
- src/quayside/controllers/deploy_controller.py — parse_ports, the port rule quoted here
- src/quayside/core/models/project_profile.py — DeploymentProfile, what step eight writes out
- docs/safety-model.md — the ownership registry and the gates step four describes
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from quayside.controllers.deploy_controller import parse_ports, requested_bindings
from quayside.core.errors import QuaysideError
from quayside.core.models import BindingRequest

__all__ = [
    "SETUP_STEPS",
    "STEP_KEYS",
    "Field",
    "FieldKind",
    "ReviewRow",
    "SetupStep",
    "bindings_for",
    "blocking_problem",
    "first_problem",
    "is_yes",
    "review_rows",
    "step_for",
]

# A toggle's answer, stored in the same string map as every other field so the flow has exactly one
# place its answers live. Any other value is off, which is what makes a missing key mean "off".
YES = "yes"

# An absolute Windows path: a drive letter, or a UNC share. The deploy root names a folder on the
# far side, so a POSIX-looking path is not a style difference — it is an answer describing the
# wrong machine, and it would be discovered halfway through an apply.
_WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)")

# IIS accepts a great deal in a site name, but a separator in one produces a path that reads as a
# nested application and a pool name that cannot be quoted safely into an appcmd argument.
_NAME_REFUSED = re.compile(r"[\\/:*?\"<>|]")


class FieldKind(Enum):
    """
    The four shapes an answer can take, which is all the flow needs to draw one.

    Deliberately not one per field. A richer vocabulary would push layout decisions into the copy,
    and the whole arrangement here depends on a step being describable without knowing which
    widget class renders it.

    TAGS: gui, enum, layout, ux
    """

    TEXT = "text"
    FOLDER = "folder"
    CHOICE = "choice"
    TOGGLE = "toggle"


@dataclass(frozen=True)
class Field:
    """
    One question: what it is called, how it is drawn, and the hint underneath it.

    `hint` is a single line under the input, for the thing that is true of this field but is not
    worth a paragraph — the format of a thumbprint, the fact that a default of 80 is usually right.
    Anything longer belongs in the step's explanation, where it will actually be read.

    TAGS: gui, value-object, ux, layout
    """

    key: str
    label: str
    kind: FieldKind = FieldKind.TEXT
    placeholder: str = ""
    hint: str = ""
    default: str = ""


@dataclass(frozen=True)
class SetupStep:
    """
    One step: its place in the stepper, the concept it teaches, and the answers it collects.

    `action` names the inline check this step offers — a connection test, a project inspection, a
    look at the server's site names, a DNS lookup — or is empty when the step asks for nothing that
    can be checked. It is a string rather than a callable because this module is the script and
    `page.py` is the machinery; a callable here would put controller wiring into the copy.

    `extra_action` is a second offer on the same step, named the same way. Step two has one: a
    step that can only be answered from a list is a dead end when the list is empty, and sending
    the operator to another screen to fill it abandons the flow they are halfway through.

    TAGS: gui, value-object, ux, navigation, workflow
    """

    key: str
    number: str
    title: str
    heading: str
    explanation: str
    consequence: str = ""
    severity: str = "warn"
    fields: tuple[Field, ...] = ()
    action: str = ""
    action_label: str = ""
    extra_action: str = ""
    extra_action_label: str = ""
    next_label: str = "Next"


SETUP_STEPS: tuple[SetupStep, ...] = (
    SetupStep(
        key="premise",
        number="1",
        title="Premise",
        heading="You are a guest on somebody else's server",
        explanation=(
            "The machine at the other end is already running other people's businesses. Nothing "
            "quayside does is allowed to disturb them, and the whole tool is arranged around "
            "that: it reads the server without changing anything (inventory), checks eighteen "
            "things that could go wrong (preflight), writes down every command it intends to run "
            "(plan), makes you approve the ones that carry risk (approve), runs only those "
            "(apply), and records each one as it happens so the lot can be undone in reverse "
            "(journal). This flow collects the handful of answers those stages need."
        ),
        consequence=(
            "Nothing in these eight steps changes anything on the server. They read, and they "
            "save a file on this machine. The first thing that touches the far side is the apply "
            "stage, and it will not start until you have read a plan and typed a confirmation."
        ),
        severity="info",
        next_label="Start",
    ),
    SetupStep(
        key="server",
        number="2",
        title="Server",
        heading="Which machine, and how this tool talks to it",
        explanation=(
            "A server profile is an address, a username, and a reference to a secret in Windows "
            "Credential Manager - never the secret itself. Two channels can carry the session. "
            "SSH is Windows OpenSSH on the far side and is the one to prefer. WinRM is PowerShell "
            "remoting over HTTPS on port 5986, for a machine where OpenSSH is not installed. A "
            "profile left on Automatic tries both and keeps whichever answers."
        ),
        consequence=(
            "Every command runs down this channel, as this user. If that user is not an "
            "administrator, the inventory comes back reporting a server with no sites and no "
            "ports in use - and then every conflict check passes, for entirely the wrong reason. "
            "The connection test below is what tells the two apart."
        ),
        fields=(
            Field(
                key="server_profile_id",
                label="Server",
                kind=FieldKind.CHOICE,
                hint="Saved targets are shared with the Connections page. Add one here if the "
                "list is empty.",
            ),
        ),
        action="connection",
        action_label="Test this connection",
        extra_action="add_server",
        extra_action_label="Add server...",
        next_label="Next: your project",
    ),
    SetupStep(
        key="project",
        number="3",
        title="Project",
        heading="The Next.js project on this machine",
        explanation=(
            "Point at the folder that holds package.json. The build happens here, on your "
            "machine, and only the result is shipped - the server never runs npm. One line of "
            "next.config decides whether that result is usable: output: 'standalone'. With it, "
            "Next writes a self-contained server into .next/standalone carrying its own copy of "
            "the dependencies it actually uses. Without it, the build still succeeds, and "
            "produces a site that cannot start anywhere but on this machine."
        ),
        consequence=(
            "A default Next build exits zero and leaves nothing shippable behind, which is why "
            "this step reports what it found instead of trusting the exit code. Missing "
            "standalone output is not fixed here or on the server - it is one line in your own "
            "repository - so this step warns rather than stopping you."
        ),
        fields=(
            Field(
                key="project_root",
                label="Project folder",
                kind=FieldKind.FOLDER,
                placeholder=r"C:\src\acme-www",
                hint="The folder containing package.json and next.config.",
            ),
        ),
        action="project",
        action_label="Inspect this project",
        next_label="Next: name the site",
    ),
    SetupStep(
        key="names",
        number="4",
        title="Names",
        heading="The names IIS will know this site by",
        explanation=(
            "Two objects get created over there: an IIS site, and an application pool - the "
            "Windows process your site actually runs inside, which is why it gets a name of its "
            "own. Those names are also how quayside knows what is its. Every object it creates is "
            "written into an ownership registry, and before any step touches a site, a pool, a "
            "folder or a binding, it checks that registry first. Anything not in it belongs to "
            "somebody else and is refused."
        ),
        consequence=(
            "There is no flag that overrides that refusal. Taking over an object that already "
            "exists is possible, but it needs a typed confirmation and it is written into the "
            "journal - so choose names nobody else on this box would have picked. 'app' and 'web' "
            "will collide eventually, and a collision is answered with a refusal, not a merge."
        ),
        fields=(
            Field(
                key="site_name",
                label="Site name",
                kind=FieldKind.TEXT,
                placeholder="acme-www",
                hint="What this site is called in the IIS console.",
            ),
            Field(
                key="app_pool_name",
                label="Application pool",
                kind=FieldKind.TEXT,
                placeholder="acme-www",
                hint="Usually the same name. It is created as No Managed Code, which is what a "
                "Node site needs.",
            ),
        ),
        action="names",
        action_label="Check these names on the server",
        next_label="Next: where it lives",
    ),
    SetupStep(
        key="root",
        number="5",
        title="Location",
        heading="The folder on the server, and how rollback works",
        explanation=(
            "Under the deploy root, each deployment lands in a timestamped folder of its own, and "
            "a junction named 'current' points at whichever one is live. IIS is aimed at "
            "'current' and never moves again. That is why a rollback here is not a restore from "
            "backup and copies nothing: it repoints one junction at the previous release, and "
            "takes about as long as it takes to say. Older releases are kept until enough newer "
            "ones exist, then pruned."
        ),
        consequence=(
            "Give this root a folder of its own, nowhere near another site's content. If it sits "
            "inside - or contains - a folder some other site is serving from, pruning old "
            "releases deletes files belonging to a site quayside never deployed, and the journal "
            "has no record of them to put back."
        ),
        severity="fail",
        fields=(
            Field(
                key="deploy_root",
                label="Deploy root",
                kind=FieldKind.TEXT,
                placeholder=r"C:\sites\acme-www",
                hint="An absolute path on the server, not on this machine.",
            ),
        ),
        next_label="Next: how people reach it",
    ),
    SetupStep(
        key="bindings",
        number="6",
        title="Bindings",
        heading="Host headers, ports, and the binding that breaks everyone",
        explanation=(
            "A dozen sites share ports 80 and 443 on a single address. IIS tells them apart by "
            "the Host header the browser sends, so a binding is really three things: the address, "
            "the port, and the name. Give this site the name it will answer on. Over HTTPS that "
            "name travels in the TLS handshake as SNI, which is what lets several certificates "
            "live behind one port at all."
        ),
        consequence=(
            "An HTTPS binding without SNI is not scoped to your site: it seizes the certificate "
            "for the whole address and port, and every other HTTPS site on the machine starts "
            "serving yours. quayside only ever builds the SNI form - there is no field below that "
            "can ask for the other one, and the model refuses to represent it."
        ),
        severity="fail",
        fields=(
            Field(
                key="host_header",
                label="Host header",
                kind=FieldKind.TEXT,
                placeholder="www.acme.example",
                hint="The name browsers will ask for.",
            ),
            Field(
                key="ports",
                label="HTTP ports",
                kind=FieldKind.TEXT,
                default="80",
                placeholder="80",
                hint="Comma separated. 80 is almost always the only one.",
            ),
            Field(
                key="https",
                label="HTTPS",
                kind=FieldKind.TOGGLE,
                hint="Also answer on 443, scoped to the host header above with SNI.",
            ),
            Field(
                key="certificate_thumbprint",
                label="Certificate",
                kind=FieldKind.TEXT,
                placeholder="thumbprint of a certificate already in the server's store",
                hint="Optional now - the binding can be created and the certificate attached "
                "later.",
            ),
        ),
        next_label="Next: DNS",
    ),
    SetupStep(
        key="dns",
        number="7",
        title="DNS",
        heading="The one fact that is not on the server",
        explanation=(
            "IIS matches on the name in the request, so the name has to arrive in the first "
            "place. That takes an A record for your host header pointing at this server's "
            "address, created wherever the domain's DNS is hosted - not here, and not on the "
            "server. Until it exists, a site that deployed perfectly is simply unreachable at "
            "that name, and nothing in the deployment can tell you so."
        ),
        consequence=(
            "This blocks nothing. A deployment can be planned, applied and verified with no "
            "record at all, and the record added afterwards. A record you have just changed can "
            "also take minutes or hours to reach every resolver, so an answer here that looks "
            "wrong does not mean the deployment is."
        ),
        severity="info",
        action="dns",
        action_label="Look this name up now",
        next_label="Next: review",
    ),
    SetupStep(
        key="review",
        number="8",
        title="Review",
        heading="What gets written down, and what deliberately does not",
        explanation=(
            "The answers above are saved as a project file on this machine, so the second "
            "deployment asks none of them again. It records a reference to the server profile "
            "rather than a copy, so changing that server's port later carries this project with "
            "it. It holds no password and no environment variables: those are where secrets turn "
            "up, and this is a plain-text file in your own profile directory."
        ),
        consequence=(
            "Saving changes nothing on the server either. It opens the project, which unlocks the "
            "Deploy stage - and that is where the inventory, the eighteen preflight checks, the "
            "plan and the gate confirmations happen."
        ),
        severity="info",
        fields=(
            Field(
                key="display_name",
                label="Project name",
                kind=FieldKind.TEXT,
                placeholder="Acme - public site",
                hint="What this project is called on the launch screen. Only this machine sees it.",
            ),
        ),
        action="save",
        action_label="Save this project and open it",
        next_label="Saved",
    ),
)

STEP_KEYS: tuple[str, ...] = tuple(step.key for step in SETUP_STEPS)


def step_for(key: str) -> SetupStep | None:
    """
    The step with this key, or None when the key is not one of the eight.

    TAGS: gui, lookup, navigation
    """
    return next((step for step in SETUP_STEPS if step.key == key), None)


def is_yes(value: str) -> bool:
    """
    Whether a toggle stored in the answer map is on.

    TAGS: gui, ux, normalization
    """
    return value.strip().casefold() == YES


# --------------------------------------------------------------------------------------
# Refusals — the sentence beside a Next button that will not move
# --------------------------------------------------------------------------------------


def _server_problem(values: Mapping[str, str]) -> str:
    """
    Refuse a step with no server chosen, and name the action that makes one.

    Deliberately not a pointer to the Connections page. This step used to send the operator there,
    which on a first run — when the list is necessarily empty — made the second screen of the
    primary entry path a dead end.

    TAGS: gui, ux, server-profile, failure-messages, validation
    """
    if values.get("server_profile_id", "").strip():
        return ""
    return (
        "Choose a server, or press Add server... to describe one now. The password you give it "
        "goes to Windows Credential Manager, and this project file keeps only a reference to it - "
        "so nothing you type here ends up in a file that could be copied off this machine."
    )


def _project_problem(values: Mapping[str, str]) -> str:
    """
    Refuse a project folder that is empty or is not a folder on this machine.

    Whether it is a *Next* project is reported by the inspection, not refused here. That verdict
    is about the contents of somebody's repository and can be acted on after this flow; a path
    that does not exist cannot be acted on at all, because there is nothing to point at.

    TAGS: gui, ux, project, validation, failure-messages
    """
    text = values.get("project_root", "").strip()
    if not text:
        return (
            "Point at the folder that holds package.json. It is the folder you would run "
            "'npm run build' in."
        )
    if not Path(text).is_dir():
        return (
            f"There is no folder at {text} on this machine. Check the path, or use Browse to "
            "pick it."
        )
    return ""


def _names_problem(values: Mapping[str, str]) -> str:
    """
    Refuse an empty or unquotable site or pool name.

    A name already taken on the server is *not* refused here: adoption is a real workflow, it is
    gated and journaled, and this screen cannot tell a collision from a redeployment of a site
    this tool created earlier.

    TAGS: gui, ux, site, app-pool, validation, failure-messages
    """
    for key, label in (("site_name", "site"), ("app_pool_name", "application pool")):
        text = values.get(key, "").strip()
        if not text:
            return (
                f"Give the {label} a name. It is what this site is called in the IIS console, and "
                "it is how quayside recognises its own work later."
            )
        if _NAME_REFUSED.search(text):
            return (
                f'The {label} name cannot contain \\ / : * ? " < > or |. Those characters make a '
                "name IIS reads as a path, and one that cannot be quoted safely into a command."
            )
    return ""


def _root_problem(values: Mapping[str, str]) -> str:
    """
    Refuse a deploy root that is empty or is not an absolute Windows path.

    TAGS: gui, ux, path, windows, validation, failure-messages
    """
    text = values.get("deploy_root", "").strip()
    if not text:
        return (
            "Give the folder on the server that releases will land under. A folder of its own, "
            r"such as C:\sites\acme-www."
        )
    if not _WINDOWS_PATH.match(text):
        return (
            "The deploy root is a path on the server, not on this machine. Write it as an "
            r"absolute Windows path - C:\sites\acme-www, or \\fileserver\share\acme-www."
        )
    return ""


def _bindings_problem(values: Mapping[str, str]) -> str:
    """
    Refuse an unusable binding: no host header, or a port list that is not a list of ports.

    An empty host header is refused rather than allowed as a default. On a machine hosting nine
    other businesses, a binding with no host header answers for every name no other site claims -
    including names that were never meant to arrive here at all.

    TAGS: gui, ux, host-header, binding, port-conflict, validation, failure-messages
    """
    if not values.get("host_header", "").strip():
        return (
            "Give this site a host header. A binding without one answers for every name no other "
            "site on this server has claimed, which means requests meant for somebody else land "
            "here."
        )
    ports = values.get("ports", "").strip()
    if not ports:
        return "List at least one port. For an ordinary site that is 80, and only 80."
    try:
        parse_ports(ports)
    except QuaysideError as exc:
        return str(exc)
    return ""


def _review_problem(values: Mapping[str, str]) -> str:
    """
    Refuse a project with no name of its own.

    TAGS: gui, ux, project, validation, failure-messages
    """
    if values.get("display_name", "").strip():
        return ""
    return (
        "Give this project a name. It is what the launch screen shows, so make it the thing you "
        "would say out loud - 'Acme public site', not 'project 2'."
    )


_CHECKERS = {
    "server": _server_problem,
    "project": _project_problem,
    "names": _names_problem,
    "root": _root_problem,
    "bindings": _bindings_problem,
    "review": _review_problem,
}


def blocking_problem(step_key: str, values: Mapping[str, str]) -> str:
    """
    Why this step may not be left yet, or an empty string when it may.

    Four of the eight steps can never block: the premise teaches and asks nothing, and DNS is a
    fact about the internet that a deployment is allowed to precede.

    TAGS: gui, ux, validation, navigation, failure-messages
    """
    checker = _CHECKERS.get(step_key)
    return checker(values) if checker is not None else ""


def first_problem(values: Mapping[str, str]) -> str:
    """
    The refusal from the earliest step that has one, prefixed with the number of that step.

    Composed here rather than in the flow because it is a sentence rather than a state. The save
    button lives on step eight and an operator can reach it having emptied a field on the way
    past, so the answer has to name where to go back to - and that number is part of this copy.

    TAGS: gui, ux, validation, navigation, failure-messages
    """
    for step in SETUP_STEPS:
        problem = blocking_problem(step.key, values)
        if problem:
            return f"Step {step.number} is not answered yet. {problem}"
    return ""


# --------------------------------------------------------------------------------------
# The review table
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ReviewRow:
    """
    One line of the final summary: a label, the answer, and why that answer matters.

    The third column is the reason this is a table rather than a repeat of the form. A review that
    only echoes what was typed is skimmed; one that says what each answer will cause is read.

    TAGS: gui, value-object, presentation, summary
    """

    label: str
    value: str
    note: str = ""


def bindings_for(values: Mapping[str, str]) -> tuple[BindingRequest, ...]:
    """
    The bindings these answers describe: the HTTP ports as typed, then 443 if it was asked for.

    Built through the same `requested_bindings` the deploy wizard uses, so the two screens cannot
    turn the same answers into different bindings — and so there remains exactly one function in
    the application capable of producing a 443 binding at all, which is what makes "every HTTPS
    binding this tool builds carries SNI" a fact rather than a convention.

    Raises `QuaysideError` on a port list that is not one, or on HTTPS with no host header. Both
    are refused by `blocking_problem` long before this is reached; the review calls it on
    half-answered values and catches instead.

    TAGS: gui, binding, sni, host-header, factory, validation
    """
    host = values.get("host_header", "").strip()
    bindings = requested_bindings(parse_ports(values.get("ports", "")), host)
    if not is_yes(values.get("https", "")):
        return bindings
    return bindings + requested_bindings(
        (443,),
        host,
        https=True,
        certificate_thumbprint=values.get("certificate_thumbprint", "").strip(),
    )


def _binding_summary(values: Mapping[str, str]) -> str:
    """
    Describe the bindings as one line, in the shape IIS actually stores them.

    Rendered from the binding objects rather than from the answers, so the summary cannot describe
    something other than what will be created. An unusable answer produces no line at all, because
    the step it came from is already refusing to advance and has said why.

    TAGS: gui, binding, host-header, sni, presentation, summary
    """
    try:
        bindings = bindings_for(values)
    except QuaysideError:
        return "none yet"
    parts = [
        f"{binding.protocol} *:{binding.port}:{binding.host_header}"
        + (" (SNI)" if binding.protocol == "https" else "")
        for binding in bindings
    ]
    return ", ".join(parts) if parts else "none yet"


def review_rows(values: Mapping[str, str]) -> tuple[ReviewRow, ...]:
    """
    Everything collected, in the order it was asked for, with what each answer causes.

    Built from the answer map rather than from a `DeploymentProfile`, so the review renders while
    the answers are still incomplete — which is the state an operator arrives in when they walk
    back from step eight to change something.

    TAGS: gui, presentation, summary, deployment, project
    """
    return (
        ReviewRow(
            "Server",
            values.get("server_profile_id", "") or "-",
            "Referenced by id; the credential stays in Credential Manager.",
        ),
        ReviewRow(
            "Project folder",
            values.get("project_root", "") or "-",
            "Built here on every deployment; the server never runs a build.",
        ),
        ReviewRow(
            "Site",
            values.get("site_name", "") or "-",
            "Created and then owned - quayside will not touch a site it did not create.",
        ),
        ReviewRow(
            "Application pool",
            values.get("app_pool_name", "") or "-",
            "No Managed Code, which is what a Node process needs.",
        ),
        ReviewRow(
            "Deploy root",
            values.get("deploy_root", "") or "-",
            "Releases land beneath it; 'current' is the junction rollback repoints.",
        ),
        ReviewRow(
            "Bindings",
            _binding_summary(values),
            "How IIS tells this site apart from the others sharing the port.",
        ),
    )
