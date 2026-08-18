"""
Turn a real inventory capture into a committable test fixture.

Fixtures have to come from real servers — a hand-written one only ever contains the shapes its
author already thought of, which is precisely the set of cases the code already handles. But a
real capture names real domains, real physical paths, and a real host, and this repository is
public.

So a capture is sanitized rather than either committed raw or replaced with an invention. Every
identifier is replaced consistently, which keeps the structure exactly as the server produced it:
the same duplicate binding, the same stopped site holding a port, the same nine-site estate. Only
the names change.

Replacement is deterministic — the same input name always maps to the same output name — so a
re-captured inventory produces a readable diff instead of a wall of churn.

The collector already redacts credentials at capture time. This tool assumes that and verifies it
rather than repeating the work: a capture containing something that looks unredacted is rejected,
because a sanitizer that silently cleaned up a leak would hide the fact that the collector failed.

TAGS: tooling, fixtures, sanitization, privacy, inventory, testing
LINKS:
- tests/fixtures/inventory/ — where the sanitized output belongs
- scripts/collect/10-helpers.ps1 — Protect-EnvironmentEntry, the redaction this verifies
- docs/inventory-schema.md — the contract the sanitized file still has to satisfy
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

MAPPING_FILE = "sanitize-map.local.json"
EXAMPLE_FILE = "sanitize-map.example.json"


def load_mapping() -> tuple[dict[str, str], dict[str, str]]:
    """
    Read the real-name mapping from the git-ignored local file beside this script.

    The mapping is the one artefact of this tool that must never be published: it names real
    customers, and a public repository is exactly where their names should not appear. Keeping it
    out of the source means the sanitizer can be read, reviewed and reused by anyone without
    disclosing whose infrastructure it was written against.

    A missing file is a clear error rather than an empty mapping. Sanitizing with no replacements
    silently returns the input unchanged, which would hand back a "sanitized" capture that is not.

    TAGS: sanitization, privacy, configuration, source-of-truth
    """
    here = Path(__file__).resolve().parent
    path = here / MAPPING_FILE
    if not path.is_file():
        raise FileNotFoundError(
            f"{path} is missing. Copy {here / EXAMPLE_FILE} to that name and fill in the real "
            "identifiers to replace. It is git-ignored on purpose: it names customers."
        )
    document = json.loads(path.read_text(encoding="utf-8"))
    domains = dict(document.get("domains") or {})
    names = dict(document.get("names") or {})
    if not domains and not names:
        raise ValueError(f"{path} defines no replacements, so nothing would be sanitized.")
    return domains, names

# Anything matching these in a value that should already be redacted means the collector failed.
LEAK_PATTERNS = (
    re.compile(r"(?i)(password|pwd)\s*=\s*(?!\[redacted\])\S", re.MULTILINE),
    re.compile(r"(?i)(secret|token|api[-_]?key)\s*=\s*(?!\[redacted\])\S", re.MULTILINE),
)


def fake_thumbprint(real: str) -> str:
    """
    Map a certificate thumbprint to a stable fake of the same shape.

    Derived by hashing so the same certificate maps to the same fake across captures, which keeps
    the cross-references between httpSysBindings and certificates intact.

    TAGS: sanitization, certificate, deterministic
    """
    digest = hashlib.sha256(real.encode("utf-8")).hexdigest()
    return digest[: len(real)]


def sanitize_text(text: str) -> str:
    """
    Apply every replacement to one string, longest match first.

    TAGS: sanitization, text
    """
    domains, names = load_mapping()
    for real, fake in sorted(domains.items(), key=lambda kv: -len(kv[0])):
        text = re.sub(re.escape(real), fake, text, flags=re.IGNORECASE)
    for real, fake in sorted(names.items(), key=lambda kv: -len(kv[0])):
        text = text.replace(real, fake)
    return text


def unmangle_markdown_links(text: str) -> str:
    """
    Undo the `[label](url)` rewriting a chat client applies to bare URLs in pasted output.

    A capture pasted through a chat window arrives with its hostnames wrapped as markdown links.
    Left alone they would become part of the fixture and every host-header assertion would be
    written against a URL that never existed on the server.

    TAGS: sanitization, text, chat-artifact
    """
    return re.sub(r"\[([^\]]+)\]\((?:https?://)[^)]*\)", r"\1", text)


def find_leaks(document: str) -> list[str]:
    """
    Report anything that looks like an unredacted credential.

    TAGS: sanitization, security, secrets, verification
    """
    findings: list[str] = []
    for pattern in LEAK_PATTERNS:
        for match in pattern.finditer(document):
            findings.append(match.group(0)[:80])
    return findings


def sanitize(raw: str) -> tuple[str, dict]:
    """
    Produce the sanitized JSON text and a short summary of what the fixture contains.

    TAGS: sanitization, fixtures, inventory
    """
    text = unmangle_markdown_links(raw)
    parsed = json.loads(text)

    thumbprints = set()
    for cert in parsed.get("ssl", {}).get("certificates", []):
        if cert.get("thumbprint"):
            thumbprints.add(cert["thumbprint"])
    for binding in parsed.get("ssl", {}).get("httpSysBindings", []):
        if binding.get("certHash"):
            thumbprints.add(binding["certHash"])
    for site in parsed.get("iis", {}).get("sites", []):
        for binding in site.get("bindings", []):
            if binding.get("certThumbprint"):
                thumbprints.add(binding["certThumbprint"])

    text = sanitize_text(text)
    for real in sorted(thumbprints, key=len, reverse=True):
        text = re.sub(re.escape(real), fake_thumbprint(real), text, flags=re.IGNORECASE)

    result = json.loads(text)
    summary = {
        "sites": len(result.get("iis", {}).get("sites", [])),
        "appPools": len(result.get("iis", {}).get("appPools", [])),
        "certificates": len(result.get("ssl", {}).get("certificates", [])),
        "tcpListeners": len(result.get("ports", {}).get("tcpListeners", [])),
        "nodeServices": len(result.get("node", {}).get("services", [])),
        "errors": [e.get("section") for e in result.get("errors", [])],
    }
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n", summary


def main(argv: list[str] | None = None) -> int:
    """
    Sanitize a capture into a fixture; refuses if the capture still contains a credential.

    TAGS: tooling, entry-point, sanitization
    """
    parser = argparse.ArgumentParser(description="Sanitize an inventory capture into a fixture.")
    parser.add_argument("source", type=Path, help="raw inventory JSON captured from a server")
    parser.add_argument("destination", type=Path, help="where to write the sanitized fixture")
    args = parser.parse_args(argv)

    raw = args.source.read_text(encoding="utf-8-sig")

    leaks = find_leaks(raw)
    if leaks:
        print("REFUSING: the capture contains values that should have been redacted.")
        print("The collector's redaction failed; fix that rather than sanitizing around it.")
        for leak in leaks[:10]:
            print(f"  {leak}")
        return 1

    text, summary = sanitize(raw)
    args.destination.parent.mkdir(parents=True, exist_ok=True)
    args.destination.write_text(text, encoding="utf-8")

    print(f"wrote {args.destination}")
    for key, value in summary.items():
        print(f"  {key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
