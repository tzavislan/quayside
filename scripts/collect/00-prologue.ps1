<#
Read-only inventory of a live Windows web host: IIS sites and pools, TLS bindings, every
source of TCP port ownership, Node.js installations and processes, and the handful of system
facts a deployment planner needs before it touches anything.

READ-ONLY GUARANTEE. This script is safe to run against production. It reads configuration
files, the registry, CIM/WMI, the machine certificate stores, and the "show"-only faces of
netsh and appcmd. It changes no server state: no service is touched, no site or pool is
started or recycled, no configuration is written, nothing is deleted. The only write it can
ever perform is the optional -OutFile copy of its own JSON output, which the operator asks
for by name on the command line.

It writes exactly one thing to stdout: one JSON document. Progress notes and per-section
failures go to stderr via [Console]::Error, because stdout is piped straight into a parser
when this runs over SSH and a single stray line would make the JSON unparseable. Write-Warning
and Write-Verbose are deliberately not used: they write to host streams, and powershell.exe
-File with stdout redirected folds those onto stdout.

Elevation is required. Without it applicationHost.config, the HTTP.sys tables, and the
machine certificate store are all invisible, and a snapshot missing those sections reads as
"this server is empty" — the most dangerous possible false negative, because an empty
inventory is indistinguishable from "no conflicts". An unelevated run therefore emits a
refusal envelope carrying collector.elevated = false, omits every collection section so no
parser can mistake absence for emptiness, and exits 2.

This file is generated. The source lives in scripts/collect/, split by concern, and
tools/bundle_inventory.py concatenates the parts into the single script you are reading.
That split exists because an operator has to be able to copy one file onto a server and run
it — the transport uploads one file and invokes it with -File, and the wheel force-includes
this exact path — while no hand-maintained file in this repository may exceed 600 executable
lines. Edit the part that owns the function you need, never this file.

Record literals are written flat, several fields to a line, and single-statement blocks sit on
one line. That is denser than this repo's Python because a collector is mostly shape-building,
and vertical record literals would triple its length without making any of it clearer.

TAGS: inventory, read-only, collector, iis, http-sys, ssl, certificate, port-conflict,
node, json-contract, elevation, powershell
LINKS:
- docs/inventory-schema.md — the field-by-field contract for the JSON emitted here
- scripts/README.md — how this file is invoked and what else lives beside it
- src/quayside/core/models/inventory.py — the typed shapes the parser builds from this JSON
- CODING_RULES.md — rule 7, the read-only guarantee this file exists to honour
#>

[CmdletBinding()]
param(
    # Also write the JSON document to this path. The only write this script performs.
    [string] $OutFile,

    # Indent the JSON for a human reader. The default is one compressed line, which is what
    # the transport layer wants.
    [switch] $Pretty
)

# Windows PowerShell 5.1 hands the OEM codepage to a pipe unless told otherwise, which turns
# every non-ASCII certificate subject and site name into mojibake by the time it reaches the
# far end of an SSH channel. Both variables matter: one governs what the console encodes, the
# other what the pipeline encodes.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

# Native command stderr must stay a non-terminating condition: netsh and appcmd routinely
# write to stderr in situations that are informative rather than fatal.
$ErrorActionPreference = 'Continue'
# A progress bar drawn over a remoting channel is host output that can corrupt the stream.
$ProgressPreference = 'SilentlyContinue'

$script:SchemaVersion = '1.0'
$script:ScriptVersion = '1.0.0'
$script:CollectionErrors = @()
$script:ProcessMap = $null
$script:ServiceList = $null


