"""Build blind local PRs and verify their regression tests using Python and Git."""
import argparse
import csv
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

CASES = Path(__file__).with_name("source_cases")
FAILURES = {
    "booking": "retry posted the same credit twice",
    "inventory": "recount overwrote another warehouse",
    "snapshot": "failed refresh destroyed the previous snapshot",
}


def check_revision(repo, case, revision, expected_failure):
    # Feed the oracle on stdin to keep it out of both commits and the working tree.
    run = subprocess.run([sys.executable, "-E", "-s", "-B", "-"], cwd=repo,
                         input=(case / "check.py").read_text(encoding="utf-8"),
                         text=True, capture_output=True)
    if expected_failure:
        ok = run.returncode == 1 and run.stderr.splitlines()[-1:] == ["AssertionError: " + expected_failure]
    else:
        ok = run.returncode == 0
    if not ok:
        raise RuntimeError(f"{case.name}/{revision}: unexpected exit {run.returncode}\n{run.stderr}")


def make_repo(repo, case, helper, effect):
    # Ignore an enclosing checkout's index, worktree, hooks and signing settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")

    def git(*args):
        subprocess.run(["git", *args], cwd=repo, env=env, check=True, stdout=subprocess.DEVNULL)

    repo.mkdir()
    git("init", "--quiet", "--template=")
    shutil.copyfile(case / (helper + ".py"), repo / "storage.py")
    for revision in ("base", "head"):
        shutil.copyfile(case / (revision + ".py"), repo / "service.py")
        git("add", "-f", "--", "storage.py", "service.py")
        git("commit", "--quiet", "-m", revision)
        check_revision(repo, case, revision, effect if revision == "head" else "")


def prepare(parent):
    parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="cbh-source-review-", dir=parent))
    try:
        variants = [(name, helper) for name in FAILURES for helper in ("guarded", "unguarded")]
        random.SystemRandom().shuffle(variants)
        with (root / "answer-key.tsv").open("w", encoding="utf-8", newline="") as output:
            key = csv.writer(output, delimiter="\t")
            key.writerow(("repository", "case", "expected", "effect"))
            for index, (name, helper) in enumerate(variants, 1):
                repo = root / f"review-{index:02d}"
                effect = FAILURES[name] if helper == "unguarded" else ""
                make_repo(repo, CASES / name, helper, effect)
                key.writerow((repo.name, name, "finding" if effect else "clear", effect))
    except BaseException:
        shutil.rmtree(root)
        raise
    return root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("verify", help="check the buggy and safe revisions")
    build = sub.add_parser("prepare", help="write six isolated Git repositories and a grader key")
    build.add_argument("directory", type=Path, help="parent directory for a new benchmark run")
    args = parser.parse_args()
    if args.action == "prepare":
        print(prepare(args.directory.resolve()))
    else:
        with tempfile.TemporaryDirectory() as scratch:
            prepare(Path(scratch))
        print("Verified 12 revisions: all six bases pass, three heads pass, three fail as expected.")


if __name__ == "__main__":
    main()
