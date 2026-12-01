import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    import tomllib
except ImportError:
    tomllib = None

from eval import run_eval
from scripts import convert_gemini_commands as commands
from scripts import setup_harness_mcp as wiring


SOURCE = Path(__file__).resolve().parents[1] / "commands/diff.md"


class InstallTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.root = self.base / "A/.gemini"
        self.registry = self.base / "receipts"
        self.path = self.root / commands.COMMAND

    @unittest.skipUnless(tomllib, "TOML parsing requires Python 3.11+")
    def test_installed_toml_contains_only_the_local_review(self):
        commands.install(self.root, self.registry, SOURCE)
        self.assertEqual(list(self.root.rglob("*.toml")), [self.root / "commands/cbh/diff.toml"])
        with self.path.open("rb") as installed:
            prompt = tomllib.load(installed)["prompt"]
        self.assertIn("/cbh:diff --source <base> [head]", prompt)
        self.assertIn("git diff --no-ext-diff --no-textconv", prompt)
        self.assertEqual(prompt.count("{{args}}"), 1)
        self.assertNotIn("recon/<target>/manifest.json", prompt)

    def test_existing_and_edited_commands_survive_install_and_uninstall(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"user-owned")
        with self.assertRaisesRegex(ValueError, "Preserving"):
            commands.install(self.root, self.registry, SOURCE)
        commands.uninstall(self.registry)
        self.assertEqual(self.path.read_bytes(), b"user-owned")
        self.path.unlink()
        commands.install(self.root, self.registry, SOURCE)
        commands.install(self.root, self.registry, SOURCE)
        self.path.write_bytes(b"edited after install")
        with self.assertRaisesRegex(ValueError, "modified"):
            commands.install(self.root, self.registry, SOURCE)
        commands.uninstall(self.registry)
        self.assertEqual(self.path.read_bytes(), b"edited after install")

    def test_uninstall_targets_recorded_home_even_with_identical_other_file(self):
        commands.install(self.root, self.registry, SOURCE)
        self.assertIn(b"{{args}}", self.path.read_bytes())
        other = self.base / "B/.gemini" / commands.COMMAND
        other.parent.mkdir(parents=True)
        other.write_bytes(self.path.read_bytes())
        with patch.dict(os.environ, {"GEMINI_CLI_HOME": str(self.base / "B")}):
            commands.uninstall(self.registry)
        self.assertFalse(self.path.exists())
        self.assertTrue(other.is_file())

    @unittest.skipIf(os.name == "nt", "symlink creation may require privileges")
    def test_redirected_parent_is_preserved(self):
        commands.install(self.root, self.registry, SOURCE)
        dest = self.base / "user-commands"
        self.path.parent.rename(dest)
        self.path.parent.symlink_to(dest, target_is_directory=True)
        with self.assertRaises(ValueError):
            commands.install(self.root, self.registry, SOURCE)
        commands.uninstall(self.registry)
        self.assertTrue((dest / "diff.toml").is_file())


class InstallerEntryPointTests(unittest.TestCase):
    def check_installer(self, shell):
        binary = shutil.which(shell)
        if not binary or (shell == "bash" and os.name == "nt"):
            self.skipTest(f"{shell} installer unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            repo = base / "repo"
            for name in ("scripts", "commands", "skills/fixture"):
                (repo / name).mkdir(parents=True)
            root = SOURCE.parents[1]
            for name in ("scripts/install.sh", "scripts/install.ps1",
                         "scripts/convert_gemini_commands.py", "commands/diff.md"):
                shutil.copy2(root / name, repo / name)
            for name in ("scripts/hunt.sh", "scripts/hunt.ps1", "skills/fixture/SKILL.md"):
                (repo / name).write_text("# Local installer fixture\n", encoding="utf-8")
            user = base / "user"
            user.mkdir()
            env = dict(os.environ, HOME=str(user), USERPROFILE=str(user),
                       GEMINI_CLI_HOME=str(base / "A"), XDG_CONFIG_HOME=str(user / "config"),
                       POWERSHELL_TELEMETRY_OPTOUT="1")
            if shell == "bash":
                cmd = [binary, str(repo / "scripts/install.sh")]
                install, remove = ["--gemini", "--no-shell"], ["--uninstall"]
            else:
                cmd = [binary, "-NoLogo", "-NoProfile", "-NonInteractive"]
                actual = subprocess.check_output(cmd + ["-Command", "$HOME"], env=env, text=True)
                if Path(actual.strip()).resolve() != user:
                    self.skipTest("PowerShell did not select the disposable profile")
                cmd += ["-File", str(repo / "scripts/install.ps1")]
                install, remove = ["-Gemini", "-NoProfile"], ["-Uninstall"]
            path = base / "A/.gemini" / commands.COMMAND
            path.parent.mkdir(parents=True)
            path.write_bytes(b"user owned")
            def run(args):
                return subprocess.run(cmd + args, env=env, cwd=repo, capture_output=True,
                                      stdin=subprocess.DEVNULL, timeout=45)
            self.assertNotEqual(run(install).returncode, 0)
            self.assertEqual(path.read_bytes(), b"user owned")
            path.unlink()
            self.assertEqual(run(install).returncode, 0)
            other = base / "B/.gemini" / commands.COMMAND
            other.parent.mkdir(parents=True)
            other.write_bytes(path.read_bytes())
            env["GEMINI_CLI_HOME"] = str(base / "B")
            self.assertEqual(run(remove).returncode, 0)
            self.assertFalse(path.exists())
            self.assertIn(b"{{args}}", other.read_bytes())

    def test_bash(self):
        self.check_installer("bash")

    def test_powershell(self):
        self.check_installer("pwsh")


class CredentialTests(unittest.TestCase):
    def test_preview_and_manual_merge_do_not_print_secrets_or_write(self):
        marker = "FAKE_RELEASE_TOKEN"
        with tempfile.TemporaryDirectory() as tmp, patch("os.path.expanduser", side_effect=lambda s: s.replace("~", tmp)), patch.dict(os.environ, {"GEMINI_CLI_HOME": tmp, "GITHUB_TOKEN": marker}):
            self.assertEqual(wiring.google_search_source()[2], {})
            for writer in [wiring.write_gemini, wiring.write_codex, wiring.write_opencode,
                           wiring.write_antigravity, wiring.write_hermes]:
                with self.subTest(writer=writer.__name__), contextlib.redirect_stdout(io.StringIO()) as log:
                    writer("example", [marker], {"TOKEN": marker}, True, "google-search")
                    self.assertNotIn(marker, log.getvalue())
            self.assertEqual(list(Path(tmp).iterdir()), [])
            config = Path(tmp, ".hermes/config.yaml")
            config.parent.mkdir()
            config.write_text("mcp_servers:\n  other: {}\n")
            with contextlib.redirect_stdout(io.StringIO()) as log:
                wiring.write_hermes("example", [marker], {"TOKEN": marker}, False, "google-search")
            self.assertNotIn(marker, log.getvalue())
            self.assertNotIn(marker, config.read_text())

    def test_settings_and_backup_preserve_contents_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GEMINI_CLI_HOME": tmp}):
            config = Path(tmp, ".gemini/settings.json")
            config.parent.mkdir()
            original = b'{"theme":"dark","old":"FAKE_OLD_SECRET","mcpServers":{"other":{"command":"local"}}}'
            config.write_bytes(original)
            wiring.write_gemini("python3", ["fixture.py"], {"TOKEN": "FAKE_NEW_SECRET"}, False, "test")
            backup, = config.parent.glob("settings.json.bak-*")
            self.assertEqual(backup.read_bytes(), original)
            updated = json.loads(config.read_text())
            self.assertEqual(updated["theme"], "dark")
            self.assertEqual(updated["mcpServers"]["other"], {"command": "local"})
            self.assertEqual(updated["mcpServers"]["test"]["args"], ["fixture.py"])
            if os.name != "nt":
                for path in [backup, config]:
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_new_config_does_not_copy_process_tokens(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GEMINI_CLI_HOME": tmp, "GEMINI_API_KEY": "FAKE_ENV", "GITHUB_TOKEN": "FAKE_GH"}):
            wiring.write_gemini(*wiring.google_search_source(), dry=False, name="google-search")
            config = Path(tmp, ".gemini/settings.json")
            self.assertNotIn("FAKE_", config.read_text())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)


    def test_idempotent_setup_seals_legacy_posix_permissions(self):
        if os.name != "posix":
            self.skipTest("POSIX file permissions")
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GEMINI_CLI_HOME": tmp}):
            wiring.write_gemini("python3", ["fixture.py"], {}, False, "test")
            config = Path(tmp, ".gemini/settings.json")
            config.chmod(0o644)
            wiring.write_gemini("python3", ["fixture.py"], {}, True, "test")
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o644)
            wiring.write_gemini("python3", ["fixture.py"], {}, False, "test")
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)


class BudgetTests(unittest.TestCase):
    def test_missing_cost_does_not_become_zero(self):
        self.assertEqual(run_eval.total_cost([{}, {"cost_usd": 1.25}]), "unknown")
        self.assertEqual(run_eval.total_cost([{"cost_usd": None}]), "unknown")
        self.assertEqual(run_eval.total_cost([{"cost_usd": 0}]), "$0.00")

    def test_unsupported_evaluation_never_launches_a_cli(self):
        with patch.object(run_eval.subprocess, "run") as launch:
            result = run_eval.run_agent("fixture", False, "gemini-test", 1, 1)
        self.assertIn("unsupported", result["agent_error"])
        launch.assert_not_called()
