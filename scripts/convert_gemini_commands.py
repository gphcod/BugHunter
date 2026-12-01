#!/usr/bin/env python3
"""Install and remove BugHunter's local source-review command for Gemini CLI."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import tempfile


COMMAND = Path("commands/cbh/diff.toml")


def render(source):
    text = source.read_text(encoding="utf-8")
    _, start, body = text.partition("## Local source review")
    body, end, _ = body.partition("## Recon snapshots")
    if not start or not end:
        raise ValueError("Missing local source review section")
    prompt = ("Run the local source review only if the first argument is --source. "
              "Otherwise show usage: /cbh:diff --source <base> [head].\n"
              + body.strip() + "\n\nUser arguments: {{args}}")
    return ('description = "Review a local change for data loss"\nprompt = '
            + json.dumps(prompt, ensure_ascii=False).replace("\x7f", "\\u007f") + "\n").encode()


@contextmanager
def locked_registry(registry):
    registry.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (registry / "install.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            if lock.tell() == 0:
                lock.write(b"0")
                lock.flush()
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def write_bytes(path, data, *, replace):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            if replace:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)  # Exclusive publication even for a dangling destination symlink.
        finally:
            tmp.unlink(missing_ok=True)


def record_for(root, registry):
    key = hashlib.sha256(os.fsencode(str(root))).hexdigest()
    return registry / (key + ".json")


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install(root, registry, source):
    root = root.absolute()
    path = root / COMMAND
    if root.name != ".gemini" or path.resolve() != path:
        raise ValueError("Gemini command path must be a real directory without symlinks")
    data = render(source)
    digest = hashlib.sha256(data).hexdigest()
    with locked_registry(registry):
        record = record_for(root, registry)
        if record.exists():
            owned = json.loads(record.read_text(encoding="utf-8"))
            if owned["root"] != str(root):
                raise ValueError("Invalid Gemini command ownership record")
            if path.exists() and file_digest(path) != owned["sha256"]:
                raise ValueError(f"Preserving modified command {path}")
        elif os.path.lexists(path):
            raise ValueError(f"Preserving existing command {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        old = path.read_bytes() if path.exists() else None
        if old == data:
            return
        write_bytes(path, data, replace=old is not None)
        try:
            state = json.dumps({"root": str(root), "sha256": digest}).encode()
            write_bytes(record, state, replace=True)
        except OSError:
            if file_digest(path) == digest:
                if old is None:
                    path.unlink()
                else:
                    write_bytes(path, old, replace=True)
            raise


def uninstall(registry):
    if not registry.is_dir():
        return
    with locked_registry(registry):
        for record in registry.glob("*.json"):
            owned = json.loads(record.read_text(encoding="utf-8"))
            root = Path(owned["root"])
            path = root / COMMAND
            if not root.is_absolute() or root.name != ".gemini" or record_for(root, registry) != record:
                raise ValueError("Invalid Gemini command ownership record")
            if path.resolve() == path and path.is_file() and file_digest(path) == owned["sha256"]:
                path.unlink()
            elif os.path.lexists(path):
                print(f"Preserving modified or redirected command {path}")
            record.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    registry = Path.home() / ".claude/.skill-manifests/bughunter-gemini"
    try:
        if args.uninstall:
            uninstall(registry)
        else:
            base = Path(os.environ.get("GEMINI_CLI_HOME") or Path.home()).expanduser().resolve()
            install(base / ".gemini", registry, Path(__file__).resolve().parents[1] / "commands/diff.md")
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"Gemini command setup: {exc}\n")


if __name__ == "__main__":
    main()
