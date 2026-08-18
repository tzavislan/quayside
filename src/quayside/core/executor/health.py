"""
Asking the deployed site for a page, from the server itself, before calling a deployment done.

A command that exited zero is not evidence that a site serves. The interpreter path in the
`web.config` can be wrong, `server.js` can throw on startup, the port can be claimed by a stopped
site that reclaimed it — and every one of those produces a clean apply and a dead site. This
module is the question that catches them: does an HTTP request actually come back?

**The request goes to loopback carrying the site's host header.** IIS routes by host header, so a
request to `127.0.0.1` with `Host: deploy.example.com` reaches this site and no other — without
DNS pointing anywhere yet, without touching the machine's `hosts` file, and without leaving the
box. A request to the public name would instead answer from whatever is live today, which on a
first deployment is somebody else's site.

**It is issued with `curl.exe`, and that is not a preference.** Windows PowerShell 5.1 — the only
interpreter this tool uses remotely — refuses to set `Host` through `Invoke-WebRequest -Headers`,
because `Host` is a restricted header on the underlying `HttpWebRequest`. The alternative is a
multi-statement `[System.Net.HttpWebRequest]` block, and `curl --resolve` does the same job in one
command while also sending the right SNI name on an HTTPS probe.

Nothing here raises to report a bad site. A health check that answered "down" has succeeded at its
job, exactly as a preflight check that returns FAIL has; the exceptions in this package are for
the cases where no answer could be obtained at all.

TAGS: health, monitoring, verification, loopback, host-header, execution, deployment, native-command
LINKS:
- src/quayside/core/executor/engine.py — the executor that runs this before declaring an apply done
- src/quayside/core/models/deployment.py — HealthState, the verdict scale this returns
- src/quayside/core/transport/base.py — the channel the probe is issued over
- src/quayside/core/planner/steps/swap.py — WarmUpStep, the in-plan warm-up this confirms afterwards
- docs/hosting-httpplatform.md — why a 502 means the handler never started the process
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass

from quayside.core.errors import QuaysideError
from quayside.core.models import HealthState
from quayside.core.planner import safe_argument
from quayside.core.transport import Transport

__all__ = [
    "DEFAULT_CURL_PATH",
    "GATEWAY_STATUSES",
    "HealthReading",
    "LoopbackHealthCheck",
    "classify_status",
]

# curl.exe ships in System32 on Windows Server 2019 (1803) and later. The absolute path is
# mandatory for two separate reasons: PATH resolution would let anything on the box decide which
# client runs, and in Windows PowerShell `curl` is an *alias for Invoke-WebRequest*, so the bare
# name silently runs a completely different program with completely different arguments.
DEFAULT_CURL_PATH = "C:\\Windows\\System32\\curl.exe"

# The 5xx codes IIS and HttpPlatformHandler produce when they could not reach the child process at
# all. They mean "nothing is listening behind the handler", which is a different problem from an
# application that started and then returned 500 from its own code.
GATEWAY_STATUSES = frozenset({502, 503, 504})

_STATUS_LINE = re.compile(r"^\d{3}$")

_LOOPBACK = "127.0.0.1"


def classify_status(status: int | None) -> HealthState:
    """
    Turn one HTTP status — or the absence of one — into a health verdict.

    The distinction that matters is between a site that is *not up* and a site that is up and
    answering badly, because they need opposite responses. A 404 is a healthy-enough sign: some
    process handled the request. A 502 is not: HttpPlatformHandler could not start or reach the
    Node process, which is what a wrong interpreter path or a crashed `server.js` looks like from
    outside. A 500 sits with the 404s, because the application had to be running to produce it.

    TAGS: health, verification, status-code, httpplatform, taxonomy
    """
    if status is None:
        return HealthState.DOWN
    if status in GATEWAY_STATUSES:
        return HealthState.DOWN
    if status < 400:
        return HealthState.HEALTHY
    return HealthState.DEGRADED


@dataclass(frozen=True)
class HealthReading:
    """
    What one probe — or one run of probes — found.

    `status_code` is `None` when nothing answered, which is the field that separates "the port
    refused the connection" from "the application returned 500". Both are unhappy; only one of
    them means there is a process to look at.

    TAGS: health, result, value-object, verification, status-code
    """

    state: HealthState
    url: str
    host_header: str
    status_code: int | None = None
    attempts: int = 0
    elapsed_s: float = 0.0
    detail: str = ""

    @property
    def answered(self) -> bool:
        """
        True when an HTTP response came back at all, whatever it said.

        TAGS: health, status-code
        """
        return self.status_code is not None

    @property
    def is_serving(self) -> bool:
        """
        True when the site answered well enough to call the deployment live.

        TAGS: health, verification
        """
        return self.state.is_serving

    @property
    def summary(self) -> str:
        """
        One line naming the verdict, the evidence, and how hard the tool looked.

        TAGS: health, presentation, summary
        """
        evidence = (
            f"HTTP {self.status_code}" if self.answered else (self.detail or "no response")
        )
        return (
            f"{self.url} as {self.host_header}: {self.state.label} "
            f"({evidence}, {self.attempts} attempt(s), {self.elapsed_s:.1f}s)"
        )


class LoopbackHealthCheck:
    """
    Poll one deployed site over loopback until it answers or the budget runs out.

    The budget is attempts times interval rather than a wall-clock deadline, because the thing
    being waited for is a Node cold start behind HttpPlatformHandler: a handful of seconds
    normally, tens of seconds on a busy box, and never minutes. A run that exhausts the budget
    returns its last reading rather than raising, so the caller decides whether a `DEGRADED` site
    is good enough to keep.

    TAGS: health, monitoring, retry, loopback, host-header, verification
    """

    def __init__(
        self,
        host_header: str,
        *,
        port: int = 80,
        path: str = "/",
        scheme: str = "http",
        address: str = _LOOPBACK,
        attempts: int = 10,
        interval_s: float = 3.0,
        request_timeout_s: float = 15.0,
        connect_timeout_s: float = 5.0,
        curl_path: str = DEFAULT_CURL_PATH,
        pause: Callable[[float], None] = time.sleep,
    ) -> None:
        self.host_header = safe_argument(host_header)
        self.port = int(port)
        self.path = safe_argument(path if path.startswith("/") else f"/{path}")
        self.scheme = safe_argument(scheme).lower()
        self.address = safe_argument(address)
        self.attempts = max(1, attempts)
        self.interval_s = max(0.0, interval_s)
        self.request_timeout_s = request_timeout_s
        self.connect_timeout_s = connect_timeout_s
        self.curl_path = curl_path
        self.pause = pause
        if self.scheme not in ("http", "https"):
            raise ValueError(f"{scheme!r} is not a scheme this probe can issue; use http or https")

    @property
    def url(self) -> str:
        """
        The URL the probe asks for, spelled with the site's own host name.

        The host name is in the URL rather than the address because that is what makes the Host
        header and the TLS server name correct; `--resolve` is what sends the request to loopback
        anyway.

        TAGS: health, host-header, loopback
        """
        return f"{self.scheme}://{self.host_header}:{self.port}{self.path}"

    def command(self) -> str:
        """
        The single command the probe issues, exactly as it goes to the server.

        `--write-out '%{http_code}'` puts the status on stdout and `--output NUL` throws the body
        away, so a large page costs nothing to fetch. The status is wanted, not the content.

        TAGS: health, command, native-command, loopback, command-preview
        """
        resolve = f"{self.host_header}:{self.port}:{self.address}"
        return (
            f"{self.curl_path} --silent --show-error --output NUL "
            "--write-out '%{http_code}' "
            f"--connect-timeout {self.connect_timeout_s:.0f} "
            f"--max-time {self.request_timeout_s:.0f} "
            f'--resolve "{resolve}" "{self.url}"'
        )

    def probe(self, transport: Transport) -> HealthReading:
        """
        Issue the request once and report what came back.

        A transport-level failure — the channel died, the command outlived its timeout — is
        reported as `UNKNOWN` rather than `DOWN`. The site may be perfectly healthy; what failed
        was the ability to ask, and saying "down" would be a claim this probe cannot support.

        TAGS: health, verification, status-code, error-handling
        """
        started = time.monotonic()
        try:
            result = transport.run_ps(self.command(), timeout=self.request_timeout_s + 30.0)
        except QuaysideError as error:
            return HealthReading(
                state=HealthState.UNKNOWN,
                url=self.url,
                host_header=self.host_header,
                attempts=1,
                elapsed_s=time.monotonic() - started,
                detail=f"the probe could not be issued: {error}",
            )

        status = _read_status(result.stdout)
        detail = (result.stderr or "").strip()
        if status is None and not detail:
            detail = f"curl exited {result.exit_code} without a status code"
        return HealthReading(
            state=classify_status(status),
            url=self.url,
            host_header=self.host_header,
            status_code=status,
            attempts=1,
            elapsed_s=time.monotonic() - started,
            detail="" if status is not None else detail,
        )

    def wait(
        self,
        transport: Transport,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> HealthReading:
        """
        Probe repeatedly until the site serves, or until the attempt budget is spent.

        Only `UNKNOWN` stops the loop early: if the channel is gone, waiting longer cannot help
        and every further attempt is one more command sent into a dead connection.

        TAGS: health, retry, monitoring, verification
        """
        started = time.monotonic()
        reading = HealthReading(
            state=HealthState.UNKNOWN,
            url=self.url,
            host_header=self.host_header,
            detail="the probe never ran",
        )
        for attempt in range(1, self.attempts + 1):
            reading = self.probe(transport)
            reading = HealthReading(
                state=reading.state,
                url=reading.url,
                host_header=reading.host_header,
                status_code=reading.status_code,
                attempts=attempt,
                elapsed_s=time.monotonic() - started,
                detail=reading.detail,
            )
            if reading.is_serving or reading.state is HealthState.UNKNOWN:
                break
            if on_progress is not None and attempt < self.attempts:
                on_progress(
                    f"{self.url} is not serving yet ({reading.detail or reading.status_code}); "
                    f"retrying in {self.interval_s:.0f}s "
                    f"(attempt {attempt + 1} of {self.attempts})"
                )
            if attempt < self.attempts:
                self.pause(self.interval_s)
        if on_progress is not None:
            on_progress(reading.summary)
        return reading


def _read_status(stdout: str) -> int | None:
    """
    Read the status code curl wrote, or None when it never got one.

    curl writes `000` for `%{http_code}` when no response arrived, which is the value that has to
    be told apart from a real code — treating it as a number would report a site as answering
    with status zero.

    TAGS: health, parsing, status-code
    """
    lines = [line.strip() for line in (stdout or "").splitlines() if line.strip()]
    if not lines or not _STATUS_LINE.match(lines[-1]):
        return None
    status = int(lines[-1])
    return status if status >= 100 else None
