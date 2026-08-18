"""
A case-insensitive Windows filesystem held in memory, with junctions that actually resolve.

Junctions are the reason this is a model rather than a dictionary of paths. The deploy layout
puts each release in its own directory and points `current` at one of them, so a rollback is a
junction swap and nothing else — a filesystem that treated the junction as an ordinary directory
would let a rollback test pass while the swap never happened.

The refusals are the other half. `Set-Content` does not create parent directories, `New-Item
-ItemType Junction` will not point at a target that does not exist, and PowerShell will not remove
a non-empty directory without `-Recurse`. Each of those is reproduced here, because a filesystem
more forgiving than the real one turns a mis-ordered plan into a passing test and a failed
deployment.

TAGS: filesystem, windows, path, junction, tar, rollback, test-infrastructure
LINKS:
- src/quayside/core/simulator/errors.py — ServerRefusal, raised for every refusal modelled here
- src/quayside/core/simulator/virtual_server.py — owns one of these and seeds it from a capture
- src/quayside/core/simulator/fake_transport.py — maps New-Item and tar.exe onto these methods
"""

from __future__ import annotations

from dataclasses import dataclass

from quayside.core.simulator.errors import ServerRefusal

__all__ = [
    "DIRECTORY",
    "FILE",
    "JUNCTION",
    "VirtualFile",
    "VirtualFilesystem",
    "normalize_path",
]

FILE = "file"
DIRECTORY = "directory"
JUNCTION = "junction"


def normalize_path(path: str) -> str:
    """
    Canonicalise a Windows path so two spellings of one location compare equal.

    Forward slashes become backslashes, quotes and repeated separators are dropped, and any
    trailing separator is removed, so `"C:/inetpub\\\\quayside\\"` and `C:\\inetpub\\quayside`
    are the same location. Case is preserved in the result and folded only when a path is used as
    a key, because Windows displays what you typed and matches what you meant.

    UNC paths are out of scope: this models a drive-letter estate, and a deployment that wrote to
    a share would be depending on availability the tool cannot promise.

    TAGS: path, filesystem, windows, normalization
    """
    text = path.strip().strip('"').strip("'").replace("/", "\\")
    return "\\".join(part for part in text.split("\\") if part)


@dataclass
class VirtualFile:
    """
    One entry in the virtual filesystem: a file, a directory, or a junction.

    `members` carries the entry names of an archive that was uploaded here, recorded when the
    real local file parsed as a tar. That is what lets `tar.exe -xf` create the paths the payload
    actually contains rather than a shape somebody imagined.

    TAGS: filesystem, windows, tar, value-object
    """

    path: str
    kind: str = FILE
    data: bytes = b""
    target: str = ""
    members: tuple[str, ...] = ()


class VirtualFilesystem:
    """
    A case-insensitive Windows filesystem held in memory, with junctions that resolve.

    Junctions are modelled rather than ignored because the deploy layout depends on them: a
    release lands in its own directory and `current` is repointed at it, so a rollback is a
    junction swap. A filesystem that treated the junction as an ordinary directory would let a
    rollback test pass without the swap ever happening.

    TAGS: filesystem, windows, path, test-infrastructure
    """

    def __init__(self) -> None:
        self._entries: dict[str, VirtualFile] = {}

    @property
    def paths(self) -> tuple[str, ...]:
        """
        Every path that exists, sorted — the whole tree, for assertions and for debugging.

        TAGS: filesystem, iteration
        """
        return tuple(sorted(entry.path for entry in self._entries.values()))

    def entry(self, path: str) -> VirtualFile | None:
        """
        Look up one entry by path, following junctions in the leading components.

        TAGS: filesystem, lookup
        """
        return self._entries.get(self.resolve(path).lower())

    def exists(self, path: str) -> bool:
        """
        Report whether anything exists at this path.

        TAGS: filesystem, lookup
        """
        return self.entry(path) is not None

    def is_directory(self, path: str) -> bool:
        """
        Report whether this path is a directory, or a junction pointing at one.

        TAGS: filesystem, lookup
        """
        found = self.entry(path)
        return found is not None and found.kind in (DIRECTORY, JUNCTION)

    def resolve(self, path: str) -> str:
        """
        Rewrite a path so that every junction in it is replaced by its target.

        Walked component by component from the root, because a junction anywhere in the chain
        redirects everything beneath it — which is the whole point of pointing `current` at a
        release directory. A junction whose target leads back to one already visited is a loop,
        and is refused rather than followed until the interpreter runs out of stack.

        TAGS: filesystem, path, junction, defensive
        """
        parts = normalize_path(path).split("\\")
        resolved: list[str] = []
        seen: set[str] = set()
        for part in parts:
            resolved.append(part)
            key = "\\".join(resolved).lower()
            found = self._entries.get(key)
            while found is not None and found.kind == JUNCTION:
                if key in seen:
                    raise ServerRefusal(f"The junction at {found.path} forms a loop.")
                seen.add(key)
                resolved = normalize_path(found.target).split("\\")
                key = "\\".join(resolved).lower()
                found = self._entries.get(key)
        return "\\".join(resolved)

    def mkdir(self, path: str) -> str:
        """
        Create a directory and every missing parent, the way `New-Item -ItemType Directory` does.

        Creating a directory that already exists is a success, not an error: the step that makes
        the release root has to be safe to re-run after a partial apply.

        TAGS: filesystem, windows
        """
        resolved = self.resolve(path)
        parts = resolved.split("\\")
        for index in range(len(parts)):
            current = "\\".join(parts[: index + 1])
            found = self._entries.get(current.lower())
            if found is None:
                self._entries[current.lower()] = VirtualFile(path=current, kind=DIRECTORY)
            elif found.kind == FILE:
                raise ServerRefusal(f"An item with the specified name {current} already exists.")
        return resolved

    def write(self, path: str, data: bytes, *, members: tuple[str, ...] = ()) -> None:
        """
        Write a file, refusing when its parent directory does not exist.

        The refusal is the point. `Set-Content` does not create parents, so a plan whose steps
        are ordered wrongly fails here exactly as it would on the server, instead of quietly
        succeeding against a filesystem more forgiving than the real one.

        TAGS: filesystem, windows, ordering
        """
        resolved = self.resolve(path)
        parent, _, name = resolved.rpartition("\\")
        if parent and not self.is_directory(parent):
            raise ServerRefusal(
                f"Could not find a part of the path '{resolved}'. The directory {parent} does "
                "not exist."
            )
        if not name:
            raise ServerRefusal(f"'{path}' is not a valid file path.")
        self._entries[resolved.lower()] = VirtualFile(
            path=resolved, kind=FILE, data=data, members=members
        )

    def read(self, path: str) -> bytes:
        """
        Read a file's bytes, refusing for a missing path or a directory.

        TAGS: filesystem, windows
        """
        found = self.entry(path)
        if found is None:
            raise ServerRefusal(f"Cannot find path '{normalize_path(path)}' because it does "
                                "not exist.")
        if found.kind != FILE:
            raise ServerRefusal(f"'{found.path}' is a directory, not a file.")
        return found.data

    def remove(self, path: str, *, recurse: bool = False) -> None:
        """
        Delete an entry, and its contents when `recurse` is set.

        A non-empty directory without `-Recurse` is refused, matching PowerShell, because the
        prompt it would otherwise raise is unanswerable in a non-interactive session and a step
        that hits it hangs rather than fails.

        TAGS: filesystem, windows, rollback
        """
        resolved = self.resolve(path)
        found = self._entries.get(resolved.lower())
        if found is None:
            raise ServerRefusal(f"Cannot remove '{resolved}' because it does not exist.")
        prefix = resolved.lower() + "\\"
        contained = [key for key in self._entries if key.startswith(prefix)]
        if contained and not recurse:
            raise ServerRefusal(
                f"The directory '{resolved}' is not empty. Re-run with -Recurse to remove it."
            )
        for key in [resolved.lower(), *contained]:
            self._entries.pop(key, None)

    def junction(self, link: str, target: str, *, force: bool = False) -> None:
        """
        Point a junction at a directory, the way `New-Item -ItemType Junction` does.

        The target must already exist and be a directory: `New-Item` refuses otherwise, and a
        deploy that repointed `current` at a release that failed to extract would leave a live
        site serving nothing. Replacing an existing junction needs `force`, which is exactly the
        motion a rollback makes.

        TAGS: filesystem, junction, rollback, windows
        """
        resolved_target = self.resolve(target)
        if not self.is_directory(resolved_target):
            raise ServerRefusal(
                f"Cannot create the junction: the target '{resolved_target}' does not exist or "
                "is not a directory."
            )
        resolved = normalize_path(link)
        parent, _, name = resolved.rpartition("\\")
        if parent and not self.is_directory(parent):
            raise ServerRefusal(f"Could not find a part of the path '{resolved}'.")
        if not name:
            raise ServerRefusal(f"'{link}' is not a valid junction path.")
        if resolved.lower() in self._entries and not force:
            raise ServerRefusal(f"An item with the specified name {resolved} already exists.")
        self._entries[resolved.lower()] = VirtualFile(
            path=resolved, kind=JUNCTION, target=resolved_target
        )

    def children(self, path: str) -> tuple[str, ...]:
        """
        List the immediate children of a directory, sorted.

        TAGS: filesystem, iteration
        """
        prefix = self.resolve(path).lower() + "\\"
        return tuple(sorted(
            entry.path for key, entry in self._entries.items()
            if key.startswith(prefix) and "\\" not in key[len(prefix):]
        ))

    def copy(self, source: str, destination: str) -> None:
        """
        Copy one file to another path.

        TAGS: filesystem, windows
        """
        self.write(destination, self.read(source))

    def extract(self, archive: str, destination: str) -> tuple[str, ...]:
        """
        Unpack an archive into a directory, creating every path its member list names.

        Members were recorded when the archive was uploaded, by reading the real local file as a
        tar — so what appears here is what the payload genuinely contains. An archive whose
        members were never recorded is refused rather than silently expanding to nothing, because
        an empty release directory that reports success is the failure this whole module exists
        to make impossible.

        TAGS: tar, artifact, filesystem, execution
        """
        found = self.entry(archive)
        if found is None or found.kind != FILE:
            raise ServerRefusal(f"tar: {normalize_path(archive)}: Cannot open: No such file")
        if not self.is_directory(destination):
            raise ServerRefusal(f"tar: {normalize_path(destination)}: Cannot chdir: No such "
                                "file or directory")
        if not found.members:
            raise ServerRefusal(
                f"tar: {found.path} carries no recorded members. Upload it with put_file() from "
                "a real archive so the simulator knows what it expands to."
            )
        created: list[str] = []
        for member in found.members:
            target = f"{self.resolve(destination)}\\{normalize_path(member)}"
            if member.endswith("/"):
                self.mkdir(target)
            else:
                parent = target.rpartition("\\")[0]
                if parent:
                    self.mkdir(parent)
                self.write(target, b"")
            created.append(normalize_path(target))
        return tuple(created)
