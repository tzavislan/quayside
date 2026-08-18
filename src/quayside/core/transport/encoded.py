"""
Builds the exact `powershell.exe -EncodedCommand` invocation every transport sends, and decodes
what comes back.

Four details in this module are protocol requirements rather than preferences, and each one is a
silent failure when it is got wrong. The payload is base64 of **UTF-16LE**, because that is what
`-EncodedCommand` decodes; a UTF-8 payload decodes into garbage on the far end and PowerShell
reports a parse error against text the operator never wrote. The wrapper injects a UTF-8 console
preamble, because Windows PowerShell 5.1 otherwise emits the machine's OEM code page down a
redirected pipe and every non-ASCII character in a site name arrives mangled. It appends
`exit $LASTEXITCODE`, because without it the process exits 0 whatever the last native command
did. And the whole thing rides on a command line, so it is bounded — hence the size guard here
rather than a truncated command discovered on a server.

The executable is `powershell.exe` and must never be `pwsh`. Under PowerShell 7 the
`WebAdministration` and `IISAdministration` modules load through the `WinPSCompatSession` shim
and hand back deserialized objects with a broken `IIS:` drive. Nothing errors; the data is simply
wrong, which is the worst way for a deployment tool to fail.

TAGS: transport, powershell, encoding, command-line, command, windows
LINKS:
- src/quayside/core/transport/base.py — the contract whose implementations all funnel through here
- src/quayside/core/errors.py — TransportError, raised when a payload cannot fit on a command line
- docs/architecture.md — section 4 fixes this command shape for every transport
- docs/server-prep.md — why the server's default shell does not change any of this
"""

from __future__ import annotations

import base64

from quayside.core.errors import TransportError

__all__ = [
    "CMD_SHELL_COMMAND_LINE_CHARS",
    "CONSOLE_PREAMBLE",
    "EXIT_TRAILER",
    "FILE_ENCODING",
    "MAX_COMMAND_LINE_CHARS",
    "PAYLOAD_ENCODING",
    "POWERSHELL_ARGUMENTS",
    "POWERSHELL_EXECUTABLE",
    "STREAM_ENCODING",
    "build_encoded_command",
    "command_prefix",
    "decode_encoded_command",
    "decode_file_bytes",
    "decode_payload",
    "decode_stream",
    "encode_payload",
    "max_script_chars",
    "wrap_script",
]

# Windows PowerShell 5.1. Never pwsh — see the module docstring. The bare name is deliberate:
# the absolute path depends on the server's %SystemRoot%, and a 64-bit session resolves it
# through PATH to the 64-bit copy, which is the one that can see %windir%\System32\inetsrv.
POWERSHELL_EXECUTABLE = "powershell.exe"

# Fixed and ordered. -NoProfile keeps an operator's $PROFILE from redefining cmdlets under us,
# -NonInteractive turns any prompt into an error instead of a hang, and -ExecutionPolicy Bypass
# applies to this process only — it changes no machine setting.
POWERSHELL_ARGUMENTS = (
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-EncodedCommand",
)

# What -EncodedCommand decodes. Not negotiable, and not UTF-8.
PAYLOAD_ENCODING = "utf-16-le"

# How the far side's stdout and stderr are decoded once the preamble above has run.
STREAM_ENCODING = "utf-8"

# How a file PowerShell wrote is decoded. Set-Content and Out-File both like to leave a BOM.
FILE_ENCODING = "utf-8-sig"

# Both lines are needed and they do different jobs: [Console]::OutputEncoding governs how this
# process decodes the bytes a native command such as appcmd.exe writes, and $OutputEncoding
# governs the bytes PowerShell writes onward. Setting only one leaves half the path in the OEM
# code page.
#
# $ErrorActionPreference is deliberately NOT set here. Forcing 'Stop' would change the error
# semantics of every script the tool ever sends — including the collector, which reports a
# section it could not read and carries on — and that decision belongs to the script, not to the
# envelope around it.
CONSOLE_PREAMBLE = "\n".join(
    (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        "$OutputEncoding = [System.Text.Encoding]::UTF8",
    )
)

# Without this the process exit code is PowerShell's own, which is 0 whenever the script itself
# parsed and ran — even if every native command inside it failed. $LASTEXITCODE is $null when no
# native command ran at all, and `exit $null` is exit 0, which is the correct answer for a script
# made only of cmdlets.
EXIT_TRAILER = "exit $LASTEXITCODE"

# CreateProcess accepts a command line of 32,767 characters including its terminating null. This
# is the documented ceiling for the tool and the one docs/architecture.md quotes.
MAX_COMMAND_LINE_CHARS = 32767

# The lower ceiling that applies when the command line passes through cmd.exe on its way to
# powershell.exe — which is what happens over SSH when the server's OpenSSH DefaultShell is left
# at its factory value. A transport that knows it is in that position passes this as `limit`
# rather than discovering the truncation as a PowerShell parse error on a production box.
CMD_SHELL_COMMAND_LINE_CHARS = 8191


def command_prefix(executable: str = POWERSHELL_EXECUTABLE) -> str:
    """
    Build everything on the command line up to and including the trailing space before base64.

    An executable containing a space is quoted, because an absolute interpreter path under
    `C:\\Program Files\\` would otherwise be read as two arguments and the first switch would be
    swallowed as a file name.

    TAGS: transport, powershell, command-line, command
    """
    quoted = f'"{executable}"' if " " in executable else executable
    return " ".join((quoted, *POWERSHELL_ARGUMENTS)) + " "


def wrap_script(script: str) -> str:
    """
    Put the console preamble in front of a script and the exit trailer behind it.

    Callers pass the PowerShell they care about; this adds the two pieces that make its output
    readable and its failure visible. An empty script still gets both, so a bare connectivity
    probe exercises exactly the same envelope as a real command.

    TAGS: transport, powershell, encoding, command
    """
    body = script.strip("\n")
    parts = [CONSOLE_PREAMBLE]
    if body:
        parts.append(body)
    parts.append(EXIT_TRAILER)
    return "\n".join(parts)


def encode_payload(text: str) -> str:
    """
    Encode script text the way `-EncodedCommand` expects: base64 over UTF-16LE.

    The encoding is the whole point of the function. UTF-8 base64 is accepted by the command line
    and decodes on the server into alternating characters and null bytes, so the failure surfaces
    as a PowerShell syntax error in text nobody recognises.

    TAGS: transport, powershell, encoding, command-line
    """
    return base64.b64encode(text.encode(PAYLOAD_ENCODING)).decode("ascii")


def decode_payload(payload: str) -> str:
    """
    Recover the script text from a base64 `-EncodedCommand` payload.

    TAGS: transport, powershell, encoding
    """
    return base64.b64decode(payload.encode("ascii")).decode(PAYLOAD_ENCODING)


def max_script_chars(
    *,
    executable: str = POWERSHELL_EXECUTABLE,
    limit: int = MAX_COMMAND_LINE_CHARS,
) -> int:
    """
    Largest caller script, in characters, that still fits inside `limit` once encoded.

    Useful before the fact: a caller holding a script of unknown size can ask this and decide to
    upload it instead of finding out from a raised error. The arithmetic runs backwards through
    the same expansion `build_encoded_command` applies — every character becomes two UTF-16LE
    bytes, and every three bytes become four base64 characters, so the command line is roughly
    2.7 times the script plus the fixed prefix.

    TAGS: transport, powershell, command-line, validation
    """
    available = limit - len(command_prefix(executable))
    if available <= 0:
        return 0
    payload_bytes = (available // 4) * 3
    wrapped_chars = payload_bytes // 2
    # A non-empty body costs the envelope plus one newline joining it to the trailer.
    return max(0, wrapped_chars - len(wrap_script("")) - 1)


def build_encoded_command(
    script: str,
    *,
    executable: str = POWERSHELL_EXECUTABLE,
    limit: int = MAX_COMMAND_LINE_CHARS,
) -> str:
    """
    Assemble the complete command line that runs `script` on a Windows server.

    Every transport calls this, so the bytes that execute are identical whichever channel carried
    them and a command captured in the journal can be pasted into a session by hand.

    Raises `TransportError` when the result would exceed `limit`, naming both numbers and the
    remedy. Windows does not report an over-long command line as an error — it truncates — so a
    payload that silently loses its last kilobyte would run as a valid-looking prefix of the
    script the operator approved. That is the failure this guard exists to prevent, which is also
    why there is no flag to skip it.

    TAGS: transport, powershell, command-line, command, encoding
    LINKS:
    - src/quayside/core/transport/base.py — put_file plus -File is the documented alternative
    """
    wrapped = wrap_script(script)
    prefix = command_prefix(executable)
    payload = encode_payload(wrapped)
    total = len(prefix) + len(payload)
    if total > limit:
        raise TransportError(
            f"PowerShell payload too large for a command line: the script is {len(script)} "
            f"characters, which encodes to a command line of {total} characters against a limit "
            f"of {limit}. Upload the script with put_file() and invoke it with -File instead; "
            f"the largest script that fits inline here is "
            f"{max_script_chars(executable=executable, limit=limit)} characters."
        )
    return prefix + payload


def decode_encoded_command(command_line: str) -> str:
    """
    Recover the wrapped script from a full `-EncodedCommand` command line.

    The inverse of `build_encoded_command`, for tests and for anything that has to read back what
    was sent — a journal entry, a command preview, the banned-operation lint — without keeping a
    second copy of the plaintext beside the payload.

    TAGS: transport, powershell, encoding, command-line
    """
    marker = f" {POWERSHELL_ARGUMENTS[-1]} "
    index = command_line.find(marker)
    if index < 0:
        raise ValueError(f"not an -EncodedCommand command line: {command_line[:80]!r}")
    payload = command_line[index + len(marker) :].strip()
    if not payload:
        raise ValueError("-EncodedCommand is present but carries no payload")
    return decode_payload(payload)


def decode_stream(data: bytes) -> str:
    """
    Decode bytes captured from a remote stdout or stderr stream.

    Errors are replaced rather than raised. The preamble makes the far side speak UTF-8, but it
    only takes effect once PowerShell is running: anything the shell, sshd, or a crashing native
    command emits before that arrives in the machine's OEM code page. Refusing to decode it would
    turn the most useful diagnostic output the tool ever sees — the output from the run that went
    wrong — into a UnicodeDecodeError with no content.

    TAGS: transport, encoding, stdout, stderr, powershell-quirk
    """
    return data.decode(STREAM_ENCODING, errors="replace")


def decode_file_bytes(data: bytes) -> str:
    """
    Decode the contents of a file PowerShell wrote on the server.

    A byte-order mark decides the encoding when one is present. PowerShell 5.1 makes this
    necessary rather than tidy: `Set-Content` and `Add-Content` write UTF-8 with a BOM, while
    `Out-File` and `>` default to UTF-16LE with a BOM, so two lines of a script that both "write
    a text file" produce files that do not decode the same way. Text with no BOM is read as UTF-8
    with replacement, which is what the preamble produces.

    TAGS: transport, encoding, powershell-quirk, windows
    """
    for bom, encoding in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if data.startswith(bom):
            return data[len(bom) :].decode(encoding, errors="replace")
    return data.decode(FILE_ENCODING, errors="replace")
