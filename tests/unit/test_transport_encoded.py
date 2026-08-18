"""
The -EncodedCommand builder: the payload encoding, the envelope, and the size guard.

TAGS: unit-tests, transport, powershell, encoding, command-line
LINKS:
- src/quayside/core/transport/encoded.py — the module under test
- docs/architecture.md — section 4 fixes the command shape asserted here
"""

from __future__ import annotations

import base64

import pytest

from quayside.core.errors import TransportError
from quayside.core.transport.encoded import (
    CMD_SHELL_COMMAND_LINE_CHARS,
    CONSOLE_PREAMBLE,
    EXIT_TRAILER,
    MAX_COMMAND_LINE_CHARS,
    POWERSHELL_EXECUTABLE,
    build_encoded_command,
    command_prefix,
    decode_encoded_command,
    decode_file_bytes,
    decode_payload,
    decode_stream,
    encode_payload,
    max_script_chars,
    wrap_script,
)

SCRIPT = "Get-Website | Select-Object -Property Name, State"


def payload_of(command_line: str) -> str:
    """Return the base64 token that follows -EncodedCommand on a command line."""
    return command_line.split(" -EncodedCommand ", 1)[1]


# ---------------------------------------------------------------------------------------
# Command shape
# ---------------------------------------------------------------------------------------


def test_command_line_has_the_fixed_shape() -> None:
    command = build_encoded_command(SCRIPT)

    assert command.startswith(
        f"{POWERSHELL_EXECUTABLE} -NoProfile -NonInteractive "
        "-ExecutionPolicy Bypass -EncodedCommand "
    )
    assert payload_of(command)


def test_the_interpreter_is_never_pwsh() -> None:
    # PowerShell 7 loads the IIS modules through a compatibility shim and returns deserialized
    # objects with a broken IIS: drive. The failure is silent, so it is asserted mechanically.
    command = build_encoded_command(SCRIPT)

    assert "pwsh" not in command
    assert command.split(" ", 1)[0] == "powershell.exe"


def test_an_executable_path_containing_a_space_is_quoted() -> None:
    prefix = command_prefix(r"C:\Program Files\PowerShell\powershell.exe")

    assert prefix.startswith('"C:\\Program Files\\PowerShell\\powershell.exe" -NoProfile')


# ---------------------------------------------------------------------------------------
# The payload encoding — the failure this suite exists for
# ---------------------------------------------------------------------------------------


def test_payload_is_base64_of_utf16le_not_utf8() -> None:
    command = build_encoded_command(SCRIPT)
    raw = base64.b64decode(payload_of(command))
    expected = wrap_script(SCRIPT)

    assert raw == expected.encode("utf-16-le")
    assert raw != expected.encode("utf-8")
    # ASCII text in UTF-16LE is every character followed by a null byte. A UTF-8 payload has
    # none, decodes into nonsense on the server, and is reported as a syntax error in text
    # nobody wrote — which is why the encoding is asserted directly rather than via round-trip.
    assert raw[1] == 0
    assert b"\x00" in raw


def test_round_trip_recovers_the_wrapped_script() -> None:
    command = build_encoded_command(SCRIPT)

    assert decode_encoded_command(command) == wrap_script(SCRIPT)
    assert SCRIPT in decode_encoded_command(command)


def test_round_trip_survives_non_ascii() -> None:
    script = "Write-Output 'café — naïve ✓ 日本'"

    recovered = decode_encoded_command(build_encoded_command(script))

    assert script in recovered


def test_encode_payload_and_decode_payload_are_inverses() -> None:
    text = "Write-Output 'round trip'"

    assert decode_payload(encode_payload(text)) == text


def test_decode_encoded_command_rejects_anything_else() -> None:
    with pytest.raises(ValueError, match="not an -EncodedCommand"):
        decode_encoded_command("powershell.exe -Command Get-Website")

    with pytest.raises(ValueError, match="no payload"):
        decode_encoded_command("powershell.exe -EncodedCommand ")


# ---------------------------------------------------------------------------------------
# The envelope: preamble and exit trailer
# ---------------------------------------------------------------------------------------


def test_the_wrapper_adds_the_utf8_preamble_and_the_exit_trailer() -> None:
    wrapped = wrap_script(SCRIPT)

    assert wrapped.startswith(CONSOLE_PREAMBLE)
    assert wrapped.endswith(EXIT_TRAILER)
    assert SCRIPT in wrapped


def test_the_preamble_sets_both_encodings() -> None:
    # One governs how this process decodes what a native command wrote; the other governs what
    # PowerShell writes onward. Setting only one leaves half the path in the OEM code page.
    assert "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8" in CONSOLE_PREAMBLE
    assert "$OutputEncoding = [System.Text.Encoding]::UTF8" in CONSOLE_PREAMBLE


def test_the_exit_trailer_propagates_the_native_exit_code() -> None:
    assert EXIT_TRAILER == "exit $LASTEXITCODE"


def test_an_empty_script_still_gets_the_full_envelope() -> None:
    wrapped = wrap_script("")

    assert wrapped == f"{CONSOLE_PREAMBLE}\n{EXIT_TRAILER}"
    assert decode_encoded_command(build_encoded_command("")) == wrapped


def test_the_envelope_appears_exactly_once() -> None:
    wrapped = wrap_script(SCRIPT)

    assert wrapped.count(EXIT_TRAILER) == 1
    assert wrapped.count("[Console]::OutputEncoding") == 1


# ---------------------------------------------------------------------------------------
# The size guard
# ---------------------------------------------------------------------------------------


def test_a_script_at_the_limit_builds_and_one_character_more_does_not() -> None:
    budget = max_script_chars()

    command = build_encoded_command("#" * budget)
    assert len(command) <= MAX_COMMAND_LINE_CHARS

    with pytest.raises(TransportError):
        build_encoded_command("#" * (budget + 1))


def test_the_size_error_names_the_limit_and_the_actual_size() -> None:
    script = "#" * (max_script_chars() + 500)

    with pytest.raises(TransportError) as caught:
        build_encoded_command(script)

    message = str(caught.value)
    assert str(len(script)) in message
    assert str(MAX_COMMAND_LINE_CHARS) in message
    # The remedy has to be in the message: the caller is holding a script it cannot send.
    assert "-File" in message


def test_the_cmd_shell_limit_is_lower_and_is_honoured_when_passed() -> None:
    assert CMD_SHELL_COMMAND_LINE_CHARS < MAX_COMMAND_LINE_CHARS

    budget = max_script_chars(limit=CMD_SHELL_COMMAND_LINE_CHARS)
    assert budget < max_script_chars()

    command = build_encoded_command("#" * budget, limit=CMD_SHELL_COMMAND_LINE_CHARS)
    assert len(command) <= CMD_SHELL_COMMAND_LINE_CHARS

    with pytest.raises(TransportError):
        build_encoded_command("#" * (budget + 1), limit=CMD_SHELL_COMMAND_LINE_CHARS)


def test_the_budget_accounts_for_the_prefix_and_the_envelope() -> None:
    # Roughly 2.7 characters of command line per character of script: two bytes of UTF-16LE,
    # four base64 characters per three bytes.
    assert max_script_chars() < MAX_COMMAND_LINE_CHARS / 2.6
    assert max_script_chars() > MAX_COMMAND_LINE_CHARS / 2.8


# ---------------------------------------------------------------------------------------
# Decoding what comes back
# ---------------------------------------------------------------------------------------


def test_stream_decoding_never_raises_on_oem_bytes() -> None:
    # Output emitted before the preamble ran — by cmd.exe, sshd, or a crashing native command —
    # arrives in the machine's OEM code page. Losing it to a UnicodeDecodeError would discard
    # the diagnostic from the run that went wrong.
    text = decode_stream(b"Der Befehl \xfcber ist fehlgeschlagen")

    assert "Der Befehl" in text
    assert "\ufffd" in text


def test_stream_decoding_reads_utf8_output() -> None:
    assert decode_stream("café".encode()) == "café"


def test_file_decoding_strips_a_utf8_bom() -> None:
    assert decode_file_bytes(b"\xef\xbb\xbfsite-name") == "site-name"


def test_file_decoding_handles_the_utf16_that_out_file_writes() -> None:
    # Set-Content writes UTF-8 with a BOM; Out-File and > default to UTF-16LE with one. Two
    # lines of the same script that both "write a text file" do not produce the same bytes.
    assert decode_file_bytes(b"\xff\xfe" + "site-name".encode("utf-16-le")) == "site-name"
    assert decode_file_bytes(b"\xfe\xff" + "site-name".encode("utf-16-be")) == "site-name"


def test_file_decoding_reads_plain_utf8() -> None:
    assert decode_file_bytes(b"site-name") == "site-name"
