import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from annexes.system import connect_rdp, updated_hosts


class HostsTests(unittest.TestCase):
    def test_moves_exact_alias_and_preserves_other_names_and_comments(self):
        before = (
            "# keep\n"
            "192.0.2.1\texample.test old.example.test # old address\n"
            "192.0.2.2\texample.test.other\n"
        )
        after = updated_hosts(before, "192.0.2.3", "EXAMPLE.test")
        self.assertEqual(
            after,
            "# keep\n"
            "192.0.2.1\told.example.test # old address\n"
            "192.0.2.2\texample.test.other\n"
            "192.0.2.3\tEXAMPLE.test\n",
        )
        self.assertEqual(updated_hosts(after, "192.0.2.3", "example.test"), after)
        with self.assertRaises(ValueError):
            updated_hosts(before, "192.0.2.3", "invalid\nname")


class RdpTests(unittest.TestCase):
    def _run_connect_rdp(self, project, *args, **kwargs):
        captured = {}

        def fake_run(command, **run_kwargs):
            fd = int(command[1].removeprefix("/args-from:fd:"))
            os.lseek(fd, 0, os.SEEK_SET)
            captured["command"] = command
            captured["args"] = os.read(fd, 4096).decode("utf-8").splitlines()
            captured["pass_fds"] = run_kwargs.get("pass_fds")

        with (
            patch("annexes.system.shutil.which", return_value="/usr/bin/xfreerdp3"),
            patch("annexes.system.subprocess.run", side_effect=fake_run),
        ):
            connect_rdp(project, *args, **kwargs)
        return captured

    def test_connect_rdp_uses_password_or_hash_argument(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            with_password = self._run_connect_rdp(
                project, "192.0.2.10", "alice", "s3cr3t", "nla", domain="CORP"
            )
            self.assertIn("/p:s3cr3t", with_password["args"])
            self.assertFalse(any(arg.startswith("/pth:") for arg in with_password["args"]))
            self.assertIn("/d:CORP", with_password["args"])
            self.assertIn("/sec:nla", with_password["args"])

            with_hash = self._run_connect_rdp(
                project, "192.0.2.10", "alice", None, None,
                password_hash="aad3b435b51404eeaad3b435b51404ee:CD06CA7C7E10C99B1D33B7485A2ED808",
            )
            self.assertIn("/pth:CD06CA7C7E10C99B1D33B7485A2ED808", with_hash["args"])
            self.assertIn("/sec:nla", with_hash["args"])
            self.assertFalse(any(arg.startswith("/p:") for arg in with_hash["args"]))

            with_explicit_sec = self._run_connect_rdp(
                project, "192.0.2.10", "alice", None, "ext", password_hash="CD06CA7C7E10C99B1D33B7485A2ED808"
            )
            self.assertIn("/pth:CD06CA7C7E10C99B1D33B7485A2ED808", with_explicit_sec["args"])
            self.assertIn("/sec:ext", with_explicit_sec["args"])

    def test_connect_rdp_prompts_only_when_both_password_and_hash_are_omitted(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            with (
                patch("annexes.system.sys.stdin.isatty", return_value=False),
                patch("annexes.system.getpass") as mock_getpass,
            ):
                with_hash = self._run_connect_rdp(
                    project, "192.0.2.10", "alice", None, None, password_hash="deadbeef"
                )
                self.assertIn("/pth:deadbeef", with_hash["args"])
                mock_getpass.assert_not_called()

                with patch("annexes.system.shutil.which", return_value="/usr/bin/xfreerdp3"):
                    with self.assertRaises(ValueError):
                        connect_rdp(project, "192.0.2.10", "alice", None, None)

            with (
                patch("annexes.system.sys.stdin.isatty", return_value=True),
                patch("annexes.system.getpass", return_value="prompted-pw") as mock_getpass,
            ):
                prompted = self._run_connect_rdp(project, "192.0.2.10", "alice", None, None)
                mock_getpass.assert_called_once_with("RDP password: ")
                self.assertIn("/p:prompted-pw", prompted["args"])

    def test_connect_rdp_rejects_both_password_and_hash(self):
        with TemporaryDirectory() as tmp:
            with patch("annexes.system.shutil.which", return_value="/usr/bin/xfreerdp3"):
                with self.assertRaises(ValueError):
                    connect_rdp(
                        Path(tmp), "192.0.2.10", "alice", "s3cr3t", None, password_hash="deadbeef"
                    )
