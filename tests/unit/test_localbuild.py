"""
The local build pipeline, exercised end to end against a fabricated Next.js project.

No real `next build` runs here. A fake package manager is installed on PATH — a launcher that
runs this interpreter against a generated script — so the detection, the subprocess streaming and
the artifact assembly are all the production code paths, driven against a project tree that takes
a millisecond to create.

The assertions that matter most are the ones about the three trees. A standalone build that is
packaged without `.next/static` or `public/` deploys a site that starts, answers, and serves an
unstyled page whose every asset 404s, so several tests here exist purely to make that impossible
to ship quietly.

TAGS: unit-tests, build, nextjs, standalone, artifact, package-manager
LINKS:
- src/quayside/core/localbuild/nextjs.py — project detection and the streamed build
- src/quayside/core/localbuild/package.py — release assembly, verification and packing
- src/quayside/core/models/project.py — the value objects both modules return
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import zipfile
from pathlib import Path

import pytest

from quayside.core.errors import BuildError
from quayside.core.localbuild import (
    assemble_release,
    build_environment,
    build_standalone,
    copy_tree,
    declares_standalone_output,
    detect_package_manager,
    detect_project,
    file_digest,
    find_next_config,
    find_server_entry,
    pack_release,
    package_release,
    run_build,
    stream_command,
    strip_js_comments,
    verify_standalone,
)
from quayside.core.models import NextProject, PackageManager, parse_release_id

STANDALONE_CONFIG = """
/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  reactStrictMode: true,
};

module.exports = nextConfig;
"""

PLAIN_CONFIG = """
/** @type {import('next').NextConfig} */
module.exports = {
  reactStrictMode: true,
};
"""


# --------------------------------------------------------------------------------------
# Building a project on disk to inspect
# --------------------------------------------------------------------------------------


def write_project(
    root: Path,
    *,
    config: str | None = STANDALONE_CONFIG,
    config_name: str = "next.config.js",
    lockfiles: tuple[str, ...] = ("package-lock.json",),
    manifest: dict[str, object] | None = None,
) -> Path:
    """
    Create a minimal Next.js project directory.

    TAGS: unit-tests, fixtures, nextjs, project
    """
    root.mkdir(parents=True, exist_ok=True)
    document: dict[str, object] = {
        "name": "storefront",
        "version": "1.0.0",
        "scripts": {"dev": "next dev", "build": "next build"},
        "dependencies": {"next": "^14.2.3", "react": "^18.3.1"},
    }
    if manifest is not None:
        document.update(manifest)
    (root / "package.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    if config is not None:
        (root / config_name).write_text(config, encoding="utf-8")
    for name in lockfiles:
        (root / name).write_text("", encoding="utf-8")
    return root


def write_build_output(root: Path, *, standalone: bool = True, static: bool = True,
                       public: bool = True) -> None:
    """
    Fabricate what a finished `next build` leaves behind, tree by tree.

    Each tree is independently omittable, because the failures this module guards against are
    exactly the ones where two of the three are present.

    TAGS: unit-tests, fixtures, standalone, build
    """
    if standalone:
        tree = root / ".next" / "standalone"
        (tree / "node_modules" / "next").mkdir(parents=True, exist_ok=True)
        (tree / "server.js").write_text("require('./node_modules/next');", encoding="utf-8")
        (tree / "node_modules" / "next" / "index.js").write_text("//", encoding="utf-8")
        (tree / "package.json").write_text('{"name":"storefront"}', encoding="utf-8")
    if static:
        chunks = root / ".next" / "static" / "chunks"
        chunks.mkdir(parents=True, exist_ok=True)
        (chunks / "app.js").write_text("console.log('app')", encoding="utf-8")
        (chunks / "main.css").write_text("body{}", encoding="utf-8")
    if public:
        assets = root / "public"
        assets.mkdir(parents=True, exist_ok=True)
        (assets / "favicon.ico").write_bytes(b"\x00\x01")


def built_project(root: Path, **kwargs: bool) -> NextProject:
    """
    A project whose build output is already on disk.

    TAGS: unit-tests, fixtures, nextjs, standalone
    """
    write_project(root)
    write_build_output(root, **kwargs)
    return NextProject(
        root=root,
        package_manager=PackageManager.NPM,
        has_standalone_output=True,
        package_json_path=root / "package.json",
    )


def python_script(directory: Path, name: str, body: str) -> list[str]:
    """
    Write a Python script and return the argv that runs it with this interpreter.

    TAGS: unit-tests, test-infrastructure, native-command
    """
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / name
    script.write_text(body, encoding="utf-8")
    return [sys.executable, str(script)]


def install_fake_npm(bin_dir: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Path:
    """
    Put a fake `npm` at the front of PATH that runs `body` with this interpreter.

    A launcher is written rather than a Python file alone because that is the shape the real
    thing has on Windows — `npm` is a `.cmd` shim, which is why the production code resolves the
    executable through PATHEXT instead of handing a bare name to CreateProcess.

    TAGS: unit-tests, test-infrastructure, package-manager, windows
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    payload = bin_dir / "fake_npm_body.py"
    payload.write_text(body, encoding="utf-8")

    if os.name == "nt":
        launcher = bin_dir / "npm.cmd"
        launcher.write_text(f'@echo off\r\n"{sys.executable}" "{payload}" %*\r\n', encoding="utf-8")
    else:
        launcher = bin_dir / "npm"
        launcher.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{payload}" "$@"\n', encoding="utf-8"
        )
        launcher.chmod(0o755)

    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
    return launcher


FAKE_BUILD_BODY = """
import pathlib
import sys

print("info  - Creating an optimized production build")
print("warn  - one deprecation notice", file=sys.stderr)
standalone = pathlib.Path.cwd() / ".next" / "standalone"
standalone.mkdir(parents=True, exist_ok=True)
(standalone / "server.js").write_text("// server", encoding="utf-8")
print("info  - Finalizing page optimization")
"""


# --------------------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------------------


def test_detect_project_reads_the_manifest_and_the_config(tmp_path: Path) -> None:
    write_project(tmp_path / "app")

    project = detect_project(tmp_path / "app")

    assert project.name == "storefront"
    assert project.display_name == "storefront"
    assert project.next_version == "^14.2.3"
    assert project.package_manager is PackageManager.NPM
    assert project.has_standalone_output is True
    assert project.is_deployable is True
    assert project.next_config_path == tmp_path / "app" / "next.config.js"
    assert project.build_argv == ("npm", "run", "build")


def test_detect_project_reads_a_pnpm_lockfile(tmp_path: Path) -> None:
    write_project(tmp_path / "app", lockfiles=("pnpm-lock.yaml",))

    project = detect_project(tmp_path / "app")

    assert project.package_manager is PackageManager.PNPM
    assert project.build_argv == ("pnpm", "build")


def test_a_stale_npm_lockfile_does_not_outvote_pnpm(tmp_path: Path) -> None:
    write_project(tmp_path / "app", lockfiles=("pnpm-lock.yaml", "package-lock.json"))

    assert detect_project(tmp_path / "app").package_manager is PackageManager.PNPM


def test_the_corepack_field_breaks_a_tie_between_lockfiles(tmp_path: Path) -> None:
    root = write_project(
        tmp_path / "app",
        lockfiles=("pnpm-lock.yaml", "yarn.lock"),
        manifest={"packageManager": "yarn@4.1.0"},
    )

    assert detect_project(root).package_manager is PackageManager.YARN


def test_the_corepack_field_is_used_when_there_is_no_lockfile(tmp_path: Path) -> None:
    root = write_project(
        tmp_path / "app", lockfiles=(), manifest={"packageManager": "pnpm@9.1.0"}
    )

    assert detect_project(root).package_manager is PackageManager.PNPM


def test_a_project_with_no_lockfile_at_all_is_unknown(tmp_path: Path) -> None:
    root = write_project(tmp_path / "app", lockfiles=())

    assert detect_package_manager(root) is PackageManager.UNKNOWN
    # UNKNOWN still has to produce a runnable command, or detection would be a dead end.
    assert detect_project(root).build_argv == ("npm", "run", "build")


def test_a_bun_text_lockfile_is_recognised(tmp_path: Path) -> None:
    root = write_project(tmp_path / "app", lockfiles=("bun.lock",))

    assert detect_project(root).package_manager is PackageManager.BUN


def test_a_project_without_standalone_output_is_reported_not_rejected(tmp_path: Path) -> None:
    """
    The missing setting is a preflight verdict, not an engine failure.

    TAGS: unit-tests, standalone, preflight
    """
    root = write_project(tmp_path / "app", config=PLAIN_CONFIG)

    project = detect_project(root)

    assert project.has_standalone_output is False
    assert project.is_deployable is False


def test_a_commented_out_standalone_setting_does_not_count(tmp_path: Path) -> None:
    root = write_project(
        tmp_path / "app",
        config='module.exports = {\n  // output: "standalone",\n  poweredByHeader: false,\n};\n',
    )

    assert detect_project(root).has_standalone_output is False


def test_a_block_commented_standalone_setting_does_not_count(tmp_path: Path) -> None:
    root = write_project(
        tmp_path / "app",
        config='module.exports = {\n  /* output: "standalone" */\n  trailingSlash: true,\n};\n',
    )

    assert detect_project(root).has_standalone_output is False


def test_a_typescript_config_is_read(tmp_path: Path) -> None:
    root = write_project(
        tmp_path / "app",
        config_name="next.config.ts",
        config=(
            "import type { NextConfig } from 'next';\n"
            "const config: NextConfig = { output: 'standalone' };\n"
            "export default config;\n"
        ),
    )

    project = detect_project(root)

    assert project.has_standalone_output is True
    assert project.next_config_path is not None
    assert project.next_config_path.name == "next.config.ts"


def test_the_first_config_name_wins(tmp_path: Path) -> None:
    root = write_project(tmp_path / "app", config=STANDALONE_CONFIG)
    (root / "next.config.mjs").write_text(PLAIN_CONFIG, encoding="utf-8")

    found = find_next_config(root)

    assert found is not None
    assert found.name == "next.config.js"


@pytest.mark.parametrize(
    "snippet",
    [
        'output: "standalone"',
        "output: 'standalone'",
        "output:`standalone`",
        'output   :   "standalone"',
        '"output": "standalone"',
    ],
)
def test_standalone_output_is_recognised_however_it_is_quoted(snippet: str) -> None:
    assert declares_standalone_output(f"module.exports = {{ {snippet} }};") is True


@pytest.mark.parametrize(
    "snippet",
    [
        "output: process.env.STANDALONE ? 'standalone' : undefined",
        'output: "export"',
        'distDirOutput: "standalone"',
        "",
    ],
)
def test_anything_the_tool_cannot_prove_reads_as_not_configured(snippet: str) -> None:
    assert declares_standalone_output(f"module.exports = {{ {snippet} }};") is False


def test_stripping_comments_leaves_string_contents_alone() -> None:
    source = 'const site = "https://example.com/path"; // trailing\nconst n = 1; /* x */\n'

    stripped = strip_js_comments(source)

    assert "https://example.com/path" in stripped
    assert "trailing" not in stripped
    assert "/* x */" not in stripped


def test_a_missing_directory_is_a_build_error(tmp_path: Path) -> None:
    with pytest.raises(BuildError):
        detect_project(tmp_path / "nowhere")


def test_a_directory_with_no_manifest_is_a_build_error(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()

    with pytest.raises(BuildError, match="package.json"):
        detect_project(tmp_path / "app")


def test_a_malformed_manifest_is_a_build_error(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "package.json").write_text("{ not json", encoding="utf-8")

    with pytest.raises(BuildError, match="not valid JSON"):
        detect_project(root)


def test_a_project_that_is_not_next_is_a_build_error(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "api", "scripts": {"build": "tsc"}}), encoding="utf-8"
    )

    with pytest.raises(BuildError, match="Next.js"):
        detect_project(root)


def test_a_project_with_no_build_script_is_a_build_error(tmp_path: Path) -> None:
    root = write_project(tmp_path / "app", manifest={"scripts": {"dev": "next dev"}})

    with pytest.raises(BuildError, match="build"):
        detect_project(root)


# --------------------------------------------------------------------------------------
# Streaming a child process
# --------------------------------------------------------------------------------------


def test_stream_command_reports_both_streams_and_the_exit_code(tmp_path: Path) -> None:
    argv = python_script(
        tmp_path / "bin",
        "chatty.py",
        "import sys\n"
        "print('one')\nprint('two')\n"
        "print('bad', file=sys.stderr)\n"
        "sys.exit(3)\n",
    )
    seen: list[str] = []

    outcome = stream_command(argv, cwd=tmp_path, on_output=seen.append)

    assert outcome.exit_code == 3
    assert outcome.stdout_tail.splitlines() == ["one", "two"]
    assert outcome.stderr_tail.splitlines() == ["bad"]
    assert sorted(seen) == ["bad", "one", "two"]
    assert outcome.duration_seconds >= 0.0


def test_stream_command_keeps_only_the_tail_but_streams_everything(tmp_path: Path) -> None:
    argv = python_script(
        tmp_path / "bin",
        "noisy.py",
        "for index in range(50):\n    print('line', index)\n",
    )
    seen: list[str] = []

    outcome = stream_command(argv, cwd=tmp_path, on_output=seen.append, tail_lines=5)

    assert len(seen) == 50
    assert seen[0] == "line 0"
    assert outcome.stdout_tail.splitlines() == [f"line {index}" for index in range(45, 50)]


def test_stream_command_kills_a_command_that_outlives_its_budget(tmp_path: Path) -> None:
    argv = python_script(tmp_path / "bin", "sleeper.py", "import time\ntime.sleep(60)\n")

    started = time.monotonic()
    with pytest.raises(BuildError, match="did not finish"):
        stream_command(argv, cwd=tmp_path, timeout_seconds=0.5)

    assert time.monotonic() - started < 30.0


def test_stream_command_reports_an_executable_that_does_not_exist(tmp_path: Path) -> None:
    with pytest.raises(BuildError, match="could not start"):
        stream_command([str(tmp_path / "no-such-tool")], cwd=tmp_path)


# --------------------------------------------------------------------------------------
# Running the build
# --------------------------------------------------------------------------------------


def test_run_build_streams_output_and_finds_the_standalone_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_project(tmp_path / "app")
    install_fake_npm(tmp_path / "bin", monkeypatch, FAKE_BUILD_BODY)
    project = detect_project(root)
    seen: list[str] = []

    result = run_build(project, seen.append)

    assert result.succeeded is True
    assert result.is_usable is True
    assert result.exit_code == 0
    assert result.server_js_path == root / ".next" / "standalone" / "server.js"
    assert result.failure_summary == ""
    assert "info  - Creating an optimized production build" in seen
    assert "warn  - one deprecation notice" in seen
    # The resolved path is recorded rather than the bare name: "npm" alone does not say which npm.
    # PATHEXT hands back the extension in whatever case it is registered in, hence the fold.
    assert result.command[0].lower().endswith(("npm", "npm.cmd"))
    assert result.command[1:] == ("run", "build")


def test_run_build_reports_a_failed_build_as_a_result_not_an_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A build that ran and failed is an answer the operator needs to read, not an engine error.

    TAGS: unit-tests, build, result, error-handling
    """
    root = write_project(tmp_path / "app")
    install_fake_npm(
        tmp_path / "bin",
        monkeypatch,
        "import sys\nprint('Failed to compile', file=sys.stderr)\nsys.exit(1)\n",
    )
    project = detect_project(root)

    result = run_build(project)

    assert result.succeeded is False
    assert result.exit_code == 1
    assert result.is_usable is False
    assert "Failed to compile" in result.stderr_tail
    assert "exit code 1" in result.failure_summary


def test_run_build_flags_a_green_build_that_produced_no_standalone_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_project(tmp_path / "app", config=PLAIN_CONFIG)
    install_fake_npm(tmp_path / "bin", monkeypatch, "print('Compiled successfully')\n")
    project = detect_project(root)

    result = run_build(project)

    assert result.succeeded is True
    assert result.is_usable is False
    assert "standalone" in result.failure_summary


def test_build_standalone_raises_when_the_build_is_not_usable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_project(tmp_path / "app")
    install_fake_npm(
        tmp_path / "bin",
        monkeypatch,
        "import sys\nprint('Type error in app/page.tsx', file=sys.stderr)\nsys.exit(1)\n",
    )
    project = detect_project(root)

    with pytest.raises(BuildError, match="Type error in app/page.tsx"):
        build_standalone(project)


def test_run_build_names_the_package_manager_when_it_is_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_project(tmp_path / "app", lockfiles=("pnpm-lock.yaml",))
    project = detect_project(root)
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))

    with pytest.raises(BuildError, match="pnpm"):
        run_build(project)


def test_run_build_passes_build_time_variables_to_the_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    `NEXT_PUBLIC_*` values are inlined during this build and nowhere else.

    TAGS: unit-tests, build, environment, build-time
    """
    root = write_project(tmp_path / "app")
    install_fake_npm(
        tmp_path / "bin",
        monkeypatch,
        "import os\nprint('api=' + os.environ.get('NEXT_PUBLIC_API', 'unset'))\n"
        "print('colour=' + os.environ.get('NO_COLOR', 'unset'))\n",
    )
    project = detect_project(root)
    seen: list[str] = []

    run_build(project, seen.append, env={"NEXT_PUBLIC_API": "https://api.example.com"})

    assert "api=https://api.example.com" in seen
    assert "colour=1" in seen


def test_build_environment_layers_overrides_over_the_defaults() -> None:
    environment = build_environment({"NEXT_PUBLIC_SITE": "zav", "NO_COLOR": "0"})

    assert environment["NEXT_TELEMETRY_DISABLED"] == "1"
    assert environment["NEXT_PUBLIC_SITE"] == "zav"
    assert environment["NO_COLOR"] == "0"
    assert "PATH" in environment or "Path" in environment


# --------------------------------------------------------------------------------------
# Verifying an assembled release
# --------------------------------------------------------------------------------------


def test_verify_standalone_is_silent_on_a_complete_tree(tmp_path: Path) -> None:
    root = tmp_path / "release"
    (root / ".next" / "static").mkdir(parents=True)
    (root / "server.js").write_text("//", encoding="utf-8")

    assert verify_standalone(root) == ()


def test_verify_standalone_catches_the_standalone_only_copy(tmp_path: Path) -> None:
    """
    Copying `.next/standalone` alone is the classic mistake, and it must not read as complete.

    TAGS: unit-tests, standalone, verification, regression
    """
    root = tmp_path / "release"
    root.mkdir()
    (root / "server.js").write_text("//", encoding="utf-8")

    assert verify_standalone(root) == (".next/static",)


def test_verify_standalone_reports_an_empty_directory_in_full(tmp_path: Path) -> None:
    assert verify_standalone(tmp_path / "nothing") == ("server.js", ".next/static")


def test_find_server_entry_returns_the_flat_entry_point(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")

    entry = find_server_entry(project.expected_standalone_dir)

    assert entry == project.expected_standalone_dir / "server.js"


def test_find_server_entry_refuses_a_workspace_layout(tmp_path: Path) -> None:
    standalone = tmp_path / ".next" / "standalone"
    (standalone / "apps" / "web").mkdir(parents=True)
    (standalone / "apps" / "web" / "server.js").write_text("//", encoding="utf-8")

    with pytest.raises(BuildError, match="workspace build"):
        find_server_entry(standalone)


def test_find_server_entry_ignores_a_server_js_inside_node_modules(tmp_path: Path) -> None:
    standalone = tmp_path / ".next" / "standalone"
    (standalone / "node_modules" / "some-package").mkdir(parents=True)
    (standalone / "node_modules" / "some-package" / "server.js").write_text("//", encoding="utf-8")

    with pytest.raises(BuildError, match="did not produce"):
        find_server_entry(standalone)


# --------------------------------------------------------------------------------------
# Copying and assembling
# --------------------------------------------------------------------------------------


def test_copy_tree_reproduces_files_and_empty_directories(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "nested" / "deeper").mkdir(parents=True)
    (source / "nested" / "deeper" / "leaf.txt").write_text("leaf", encoding="utf-8")
    (source / "empty").mkdir()
    (source / "top.txt").write_text("top", encoding="utf-8")

    copy_tree(source, tmp_path / "destination")

    destination = tmp_path / "destination"
    assert (destination / "top.txt").read_text(encoding="utf-8") == "top"
    assert (destination / "nested" / "deeper" / "leaf.txt").read_text(encoding="utf-8") == "leaf"
    assert (destination / "empty").is_dir()


def test_copy_tree_reports_a_missing_source(tmp_path: Path) -> None:
    with pytest.raises(BuildError, match="not a directory"):
        copy_tree(tmp_path / "gone", tmp_path / "destination")


def test_assemble_release_copies_all_three_trees(tmp_path: Path) -> None:
    """
    The whole point of the module: standalone, static and public arrive as three separate copies.

    TAGS: unit-tests, standalone, artifact, regression
    """
    project = built_project(tmp_path / "app")
    seen: list[str] = []

    staging = assemble_release(project, tmp_path / "staging", on_output=seen.append)

    assert (staging / "server.js").is_file()
    assert (staging / "node_modules" / "next" / "index.js").is_file()
    assert (staging / ".next" / "static" / "chunks" / "app.js").is_file()
    assert (staging / ".next" / "static" / "chunks" / "main.css").is_file()
    assert (staging / "public" / "favicon.ico").is_file()
    assert verify_standalone(staging) == ()
    assert seen


def test_assemble_release_accepts_a_project_with_no_public_directory(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app", public=False)
    seen: list[str] = []

    staging = assemble_release(project, tmp_path / "staging", on_output=seen.append)

    assert (staging / "public").exists() is False
    assert verify_standalone(staging) == ()
    assert any("public" in line for line in seen)


def test_assemble_release_refuses_a_build_with_no_static_assets(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app", static=False)

    with pytest.raises(BuildError, match="404"):
        assemble_release(project, tmp_path / "staging")


def test_assemble_release_refuses_a_project_that_was_never_built(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app", standalone=False)

    with pytest.raises(BuildError, match="standalone"):
        assemble_release(project, tmp_path / "staging")


# --------------------------------------------------------------------------------------
# Packing the artifact
# --------------------------------------------------------------------------------------


def test_pack_release_describes_the_archive_it_wrote(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")
    staging = assemble_release(project, tmp_path / "staging")
    archive = tmp_path / "out" / "20260816-101500.zip"
    seen: list[str] = []

    artifact = pack_release(
        staging, archive, release_id="20260816-101500", on_output=seen.append
    )

    assert artifact.path == archive
    assert artifact.size_bytes == archive.stat().st_size
    assert artifact.sha256 == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert artifact.matches_digest(artifact.sha256.upper()) is True
    assert artifact.short_digest == artifact.sha256[:12]
    assert artifact.release_id == "20260816-101500"
    assert artifact.timestamp == parse_release_id("20260816-101500")
    assert seen


def test_the_archive_holds_every_tree_under_posix_paths(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")
    staging = assemble_release(project, tmp_path / "staging")

    artifact = pack_release(staging, tmp_path / "release.zip", release_id="20260816-101500")

    with zipfile.ZipFile(artifact.path) as bundle:
        names = set(bundle.namelist())
    assert "server.js" in names
    assert ".next/static/chunks/app.js" in names
    assert "public/favicon.ico" in names
    assert not any("\\" in name for name in names)


def test_pack_release_refuses_an_incomplete_tree(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "server.js").write_text("//", encoding="utf-8")

    with pytest.raises(BuildError, match=".next/static"):
        pack_release(staging, tmp_path / "release.zip", release_id="20260816-101500")


def test_pack_release_refuses_to_write_the_archive_into_its_own_source(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")
    staging = assemble_release(project, tmp_path / "staging")

    with pytest.raises(BuildError, match="inside the release tree"):
        pack_release(staging, staging / "release.zip", release_id="20260816-101500")


def test_file_digest_matches_the_bytes_on_disk(tmp_path: Path) -> None:
    target = tmp_path / "payload.bin"
    target.write_bytes(b"quayside" * 4096)

    assert file_digest(target) == hashlib.sha256(target.read_bytes()).hexdigest()


def test_package_release_produces_a_transferable_artifact(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")
    seen: list[str] = []

    artifact = package_release(
        project, tmp_path / "releases", release_id="20260816-120000", on_output=seen.append
    )

    assert artifact.path == tmp_path / "releases" / "20260816-120000.zip"
    assert artifact.source_root == tmp_path / "releases" / "20260816-120000"
    assert artifact.size_mb > 0
    assert artifact.created_at is not None
    assert artifact.created_at_utc is not None
    with zipfile.ZipFile(artifact.path) as bundle:
        names = set(bundle.namelist())
    assert {"server.js", ".next/static/chunks/app.js", "public/favicon.ico"} <= names


def test_package_release_mints_a_release_id_when_none_is_given(tmp_path: Path) -> None:
    project = built_project(tmp_path / "app")

    artifact = package_release(project, tmp_path / "releases")

    assert parse_release_id(artifact.release_id) is not None
    assert artifact.path.name == f"{artifact.release_id}.zip"
