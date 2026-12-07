"""Record and compare local report files for reviewer handoff."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path, PurePosixPath


_WINDOWS_DEVICE = re.compile(
    r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]) *(?:\.|$)", re.I
)


class EvidenceError(ValueError):
    pass


def _receipt_folder(path: Path) -> Path:
    try:
        return path.parent.resolve(strict=True)
    except RuntimeError as exc:  # Python 3.9 raises RuntimeError for symlink loops.
        raise EvidenceError("cannot resolve receipt folder") from exc


def _open_regular(path: Path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise EvidenceError("expected a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    stream = os.fdopen(os.open(path, flags), "rb")
    opened = os.fstat(stream.fileno())
    if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
        stream.close()
        raise EvidenceError("file was replaced while opening it")
    return stream


def _file_digest(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with _open_regular(path) as stream:
        before = os.fstat(stream.fileno())
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
        after = path.lstat()
    if (not os.path.samestat(before, after) or size != before.st_size
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns):
        raise EvidenceError("file changed while reading it")
    return size, digest.hexdigest()


def _relative_parts(name: str) -> tuple[str, ...]:
    path = PurePosixPath(name)
    if (not path.parts or path.is_absolute() or path.as_posix() != name
            or re.search(r'[\\:<>|?*"\x00-\x1f\x7f]', name)
            or any(part.endswith((".", " ")) or _WINDOWS_DEVICE.match(part) for part in path.parts)):
        raise EvidenceError("receipt paths must use portable relative names")
    return path.parts


def _artifact_path(root: Path, name: str) -> Path:
    parts = _relative_parts(name)
    path = root
    for part in parts:
        path /= part
        try:
            info = path.lstat()
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            break  # The file read will report the missing or inaccessible path.
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise EvidenceError("receipt paths must stay within the receipt folder and use no links")
    return root.joinpath(*parts)


def _publish_receipt(path: Path, receipt: dict) -> None:
    # Link a completed, same-directory temporary file into place without clobbering a prior receipt.
    fd, temporary = tempfile.mkstemp(prefix=".evidence-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def record(draft: Path, attachments: list[Path], output: Path) -> None:
    base = output.absolute().parent
    root = _receipt_folder(output)
    cwd = Path.cwd().resolve()
    if root != cwd and cwd not in root.parents:
        raise EvidenceError("receipt must be written within the working directory")
    _relative_parts(output.name)
    receipt_path = root / output.name
    seen = {receipt_path}
    entries = []
    for file in (draft, *attachments):
        absolute = file.absolute()
        parent = base if absolute.is_relative_to(base) else root
        if not absolute.is_relative_to(parent):
            raise EvidenceError("draft and attachments must be within the receipt folder")
        name = absolute.relative_to(parent).as_posix()
        path = _artifact_path(root, name)
        if path in seen:
            raise EvidenceError(f"duplicate receipt path {name!r}")
        seen.add(path)
        try:
            size, sha256 = _file_digest(path)
        except OSError as exc:
            raise EvidenceError(f"cannot read {name!r} ({exc.strerror})") from exc
        except EvidenceError as exc:
            raise EvidenceError(f"cannot read {name!r} ({exc})") from exc
        entries.append({"path": name, "size": size, "sha256": sha256})

    receipt = {"version": 1, "draft": entries[0], "attachments": entries[1:]}
    try:
        _publish_receipt(receipt_path, receipt)
    except FileExistsError as exc:
        raise EvidenceError("receipt already exists") from exc


def _unique_object(pairs: list[tuple]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise EvidenceError("receipt contains a duplicate JSON key")
        obj[key] = value
    return obj


def _receipt_entries(receipt_path: Path) -> list[dict]:
    with _open_regular(receipt_path) as stream:
        try:
            receipt = json.load(stream, object_pairs_hook=_unique_object)
        except EvidenceError:
            raise
        except (ValueError, RecursionError) as exc:
            raise EvidenceError("cannot parse evidence receipt as JSON") from exc
    if not isinstance(receipt, dict) or type(receipt.get("version")) is not int or receipt["version"] != 1:
        raise EvidenceError("unsupported evidence receipt version")
    if receipt.keys() != {"version", "draft", "attachments"} or not isinstance(receipt["attachments"], list):
        raise EvidenceError("invalid evidence receipt fields")
    entries = [receipt["draft"], *receipt["attachments"]]
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != {"path", "size", "sha256"}
                or not isinstance(entry["path"], str)
                or type(entry["size"]) is not int or entry["size"] < 0
                or not isinstance(entry["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise EvidenceError("invalid evidence receipt file entry")
    return entries


def verify(receipt: Path) -> list[tuple[str, str]]:
    root = _receipt_folder(receipt)
    receipt_path = root / receipt.name
    entries = _receipt_entries(receipt_path)
    paths = [_artifact_path(root, entry["path"]) for entry in entries]
    if len(set(paths)) != len(paths) or receipt_path in paths:
        raise EvidenceError("duplicate or self-referencing receipt path")

    results = []
    for path, entry in zip(paths, entries):
        try:
            size, sha256 = _file_digest(path)
        except FileNotFoundError:
            status = "missing"
        except (OSError, EvidenceError):
            status = "unreadable"
        else:
            status = "match" if (size, sha256) == (entry["size"], entry["sha256"]) else "changed"
        results.append((entry["path"], status))
    return results
