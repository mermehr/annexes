import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


REPO = Path(__file__).resolve().parents[1]


class ManagementTests(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.home = Path(workspace.name)
        self.root = self.home / "anx"
        self.current = self.home / "current"
        self.env = os.environ.copy()
        for key in ("TERM", *(key for key in self.env if key.startswith("ANNEXES_"))):
            self.env.pop(key, None)
        self.env["HOME"] = str(self.home)
        self.env["XDG_CONFIG_HOME"] = str(self.home / ".config")

    def run_command(self, *args, entrypoint="annexes.sh"):
        command = ["bash", REPO / entrypoint] if entrypoint.endswith(".sh") else ["python3", "-m", entrypoint]
        return subprocess.run(
            [*command, *args], cwd=REPO, env=self.env, capture_output=True, text=True
        )

    def test_help_needs_no_terminal_and_creates_no_files(self):
        for entrypoint, args in (
            ("annexes.sh", ("--help",)),
            ("annexes.sh", ("init", "--help")),
            ("annexes", ("--help",)),
        ):
            with self.subTest(entrypoint=entrypoint, args=args):
                result = self.run_command(*args, entrypoint=entrypoint)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("usage", result.stdout.lower())
                self.assertEqual(list(self.home.iterdir()), [])

    def test_broken_or_out_of_root_current_link_is_rejected(self):
        outside = self.home / "outside"
        outside.mkdir()
        for target in (self.root / "missing", outside):
            with self.subTest(target=target):
                self.current.symlink_to(target, target_is_directory=True)
                try:
                    result = self.run_command("note", "should not be written")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("active project", result.stderr.lower())
                    self.assertFalse((target / "notes.md").exists())
                finally:
                    self.current.unlink()

    def test_doctor_shows_config_precedence_without_creating_projects(self):
        config = self.home / "annexes.toml"
        config.write_text(
            'base_dir = "configured"\ncurrent_link = "config-link"\nhttp_port = 8081\n',
            encoding="utf-8",
        )
        self.env["ANNEXES_BASE_DIR"] = str(self.home / "environment")
        self.env["ANNEXES_HTTP_PORT"] = "8082"
        result = self.run_command("--config", str(config), "doctor")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Project root: {self.home / 'environment'}", result.stdout)
        self.assertIn(f"Current link: {self.home / 'config-link'}", result.stdout)
        self.assertIn("automatic address:8082", result.stdout)

        chosen = self.home / "flag"
        result = self.run_command("--config", str(config), "--base-dir", str(chosen), "doctor")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Project root: {chosen}", result.stdout)
        self.assertEqual(list(self.home.iterdir()), [config])

    def test_pen_force_preserves_existing_notes_and_scope(self):
        self.root.mkdir()
        shutil.copyfile(REPO / "annexes" / "assets" / "template.zip", self.root / "template.zip")
        result = self.run_command("pen", "demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        project = self.root / "demo"
        for name in ("notes.md", "scope.txt"):
            (project / name).write_text(f"existing {name}\n", encoding="utf-8")
        (project / "files").rmdir()

        result = self.run_command("pen", "--force", "demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.current.resolve(), project)
        self.assertTrue((project / "files").is_dir())
        self.assertTrue((project / "evidence").is_dir())
        for name in ("notes.md", "scope.txt"):
            self.assertEqual(
                (project / name).read_text(encoding="utf-8"), f"existing {name}\n"
            )

    def test_rdp_rejects_password_and_hash_together(self):
        result = self.run_command("rdp", "192.0.2.10", "-u", "alice", "-p", "pw", "-H", "hashval")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not allowed with argument", result.stderr)


if __name__ == "__main__":
    unittest.main()
