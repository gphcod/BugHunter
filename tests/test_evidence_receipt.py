import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import evidence


CLI = Path(__file__).resolve().parents[1] / "scripts" / "cbh.py"


class EvidenceReceiptTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.folder = self.root / "handoff"
        self.folder.mkdir()
        self.draft = self.folder / "draft.md"
        self.draft.write_bytes(b"# Reviewed draft\r\n")
        self.receipt = self.folder / "draft.md.evidence.json"

    def cli(self, *args):
        return subprocess.run([sys.executable, str(CLI), "evidence", *map(str, args)],
                              cwd=self.root, capture_output=True, text=True, timeout=10)

    def record(self, *args):
        result = self.cli("record", self.draft, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_reviewed_draft_and_attachments_round_trip_after_move(self):
        images = self.folder / "images"
        images.mkdir()
        attachment = images / "évidence.bin"
        content = b"attachment-canary" * 70000
        attachment.write_bytes(content)
        empty = images / "empty.bin"
        empty.touch()

        self.record("--attach", attachment, "--attach", empty)
        receipt_text = self.receipt.read_text(encoding="utf-8")
        receipt = json.loads(receipt_text)
        self.assertNotIn(str(self.root), receipt_text)
        self.assertNotIn("attachment-canary", receipt_text)
        self.assertEqual(receipt["attachments"], [
            {"path": "images/évidence.bin", "size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
            {"path": "images/empty.bin", "size": 0, "sha256": hashlib.sha256(b"").hexdigest()},
        ])

        moved = self.root / "moved"
        shutil.move(self.folder, moved)
        result = self.cli("verify", moved / self.receipt.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line.split()[0] for line in result.stdout.splitlines()], ["match"] * 3)
        self.assertNotIn(receipt["attachments"][0]["sha256"], result.stdout)

    def test_detects_draft_edits_and_missing_attachments(self):
        attachment = self.folder / "review.txt"
        attachment.write_bytes(b"Reviewed")
        self.record("--attach", attachment)
        self.draft.write_bytes(b"# reviewed draft\r\n")
        attachment.unlink()

        result = self.cli("verify", self.receipt)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertRegex(result.stdout, r"changed\s+'draft\.md'")
        self.assertRegex(result.stdout, r"missing\s+'review\.txt'")

    def test_record_refuses_to_replace_any_existing_receipt(self):
        self.record()
        original = self.receipt.read_bytes()
        self.draft.write_bytes(b"Revised draft")
        result = self.cli("record", self.draft)
        self.assertEqual(result.returncode, 2)
        self.assertIn("receipt already exists", result.stderr)
        self.assertEqual(self.receipt.read_bytes(), original)
        self.assertEqual(set(self.folder.iterdir()), {self.receipt, self.draft})
        revised = self.folder / "revision-2.json"
        self.record("--out", revised)
        self.assertEqual(self.cli("verify", revised).returncode, 0)
        self.assertEqual(self.cli("verify", self.receipt).returncode, 1)

    def test_record_rejects_invalid_inputs_without_writing(self):
        outside = self.root / "outside.txt"
        outside.touch()
        for args in [("--attach", outside), ("--attach", self.draft),
                     ("--attach", self.folder / "missing.txt"), ("--out", self.draft)]:
            with self.subTest(args=args):
                result = self.cli("record", self.draft, *args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.receipt.exists())
        self.assertEqual(self.draft.read_bytes(), b"# Reviewed draft\r\n")

    def test_verify_rejects_untrusted_receipt_paths_and_schema(self):
        self.record()
        original = self.receipt.read_text(encoding="utf-8")
        for path in ("../outside", "/outside", "C:/outside", "link\\outside",
                     ".. /outside", "nul.txt", "bad\0name", self.receipt.name):
            with self.subTest(path=path):
                data = json.loads(original)
                data["draft"]["path"] = path
                self.receipt.write_text(json.dumps(data), encoding="utf-8")
                result = self.cli("verify", self.receipt)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
        for invalid in ("{", original.replace('"version": 1', '"version": true'),
                        original.replace('"version": 1', '"version": 99'),
                        original.replace('"version": 1', '"version": 1, "version": 1')):
            with self.subTest(receipt=invalid):
                self.receipt.write_text(invalid, encoding="utf-8")
                self.assertEqual(self.cli("verify", self.receipt).returncode, 2)

    @unittest.skipIf(sys.platform == "win32", "creating symlinks may require privileges")
    def test_rejects_linked_artifacts_and_dangling_output(self):
        nested = self.folder / "images"
        nested.mkdir()
        attachment = nested / "review.txt"
        attachment.touch()
        self.record("--attach", attachment)
        outside = self.root / "outside"
        nested.rename(outside)
        nested.symlink_to(outside, target_is_directory=True)

        result = self.cli("verify", self.receipt)
        self.assertEqual(result.returncode, 2)
        self.assertIn("use no links", result.stderr)
        self.assertEqual(result.stdout, "")
        self.receipt.unlink()
        missing = self.root / "missing"
        self.receipt.symlink_to(missing)
        self.assertEqual(self.cli("record", self.draft).returncode, 2)
        self.assertTrue(self.receipt.is_symlink())
        self.assertFalse(missing.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes require POSIX")
    def test_refuses_to_read_named_pipe(self):
        self.record()
        self.draft.unlink()
        os.mkfifo(self.draft)
        result = self.cli("verify", self.receipt)
        self.assertEqual(result.returncode, 1)
        self.assertRegex(result.stdout, r"unreadable\s+'draft\.md'")

    def test_failed_publish_leaves_no_partial_receipt(self):
        with patch.object(Path, "cwd", return_value=self.root), patch.object(
            os, "link", side_effect=OSError(errno.EOPNOTSUPP, "hard links unsupported")
        ):
            with self.assertRaises(OSError):
                evidence.record(self.draft, [], self.receipt)
        self.assertEqual(list(self.folder.iterdir()), [self.draft])
