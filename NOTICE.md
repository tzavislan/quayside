# Third-Party Notices

TAGS: documentation, licensing, lgpl, qt, distribution
LINKS:
- [LICENSE](LICENSE) — quayside's own MIT license text
- [pyproject.toml](pyproject.toml) — the dependency set these notices cover
- [README.md](README.md) — the license summary that points here

---

## quayside

quayside is licensed under the **MIT License**. See [LICENSE](LICENSE) for the full text.

## PySide6 / Qt — LGPLv3

quayside's user interface is built with **PySide6**, the official Python bindings for the Qt
framework. PySide6 and the Qt libraries it wraps are used here under the **GNU Lesser General
Public License version 3 (LGPLv3)**.

The conditions under which the LGPL permits this combination are satisfied as follows:

- **Dynamic linking only.** quayside imports PySide6 at runtime and links against the Qt shared
  libraries dynamically. No Qt source is copied into quayside, and no Qt code is statically linked
  into a quayside binary.
- **Separately installed.** Qt is not redistributed as part of quayside's source tree. It is
  obtained by the user from PyPI as a normal dependency (`PySide6>=6.8,<7`, declared in
  [pyproject.toml](pyproject.toml)) and installed into the user's own environment.
- **User-replaceable.** Because the Qt libraries live in the environment rather than inside
  quayside, a user may replace them with a different build or version of Qt — including a modified
  one — and re-run quayside against it. Nothing in quayside prevents or detects this substitution.

**Qt source code** for the LGPL-licensed libraries is published by The Qt Company at
<https://www.qt.io/download-open-source> and in the official repositories at
<https://code.qt.io/cgit/>. PySide6's own source is available at
<https://code.qt.io/cgit/pyside/pyside-setup.git/> and on PyPI at
<https://pypi.org/project/PySide6/>.

The LGPLv3 text is available at <https://www.gnu.org/licenses/lgpl-3.0.html>.

### If quayside is ever shipped as a frozen binary

Should quayside be distributed as a PyInstaller bundle rather than from source, the same
conditions must continue to hold. PyInstaller's own license (GPLv2-or-later with an explicit
bundling exception) permits distributing applications it freezes under any license, including
proprietary ones, and imposes no license terms on the bundled application. The Qt obligation is
the binding one: a bundle must be built with **`--onedir`**, not `--onefile`, so the Qt shared
libraries remain discrete, replaceable files on disk next to the executable. `--onefile` would
also make the bundle indistinguishable from a self-extracting dropper to most antivirus engines,
so the two reasons point the same way.

## Other dependencies

| Package | License | Role in quayside |
|---|---|---|
| `qdarkstyle` | MIT | Dark stylesheet for the Qt UI |
| `paramiko` | LGPLv2.1+ | SSH transport (dynamically imported, unmodified, installed via pip) |
| `pypsrp` | MIT | WinRM/PSRP transport |
| `keyring` | MIT | Password storage via Windows Credential Manager |
| `pytest`, `pytest-qt`, `pytest-cov` | MIT | Test tooling (development only) |
| `ruff` | MIT | Linting (development only) |
| `pip-audit` | Apache-2.0 | Dependency vulnerability scanning (development only) |
| `hatchling` | MIT | Build backend |

`paramiko` is LGPL-licensed and is treated the same way as Qt: installed separately by pip,
imported dynamically, never modified, and replaceable in the user's environment.

Each package's full license text ships inside its own distribution and is installed alongside it.
