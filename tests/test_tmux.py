from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from annexes.tmux import TMUX_CONFIG, launch_session, pane_contents, save_evidence


class TmuxTests(unittest.TestCase):
    @patch("annexes.tmux.subprocess.check_output", return_value="$1\n")
    @patch("annexes.tmux.subprocess.run")
    def test_layout_and_existing_session(self, run, new_session):
        with tempfile.TemporaryDirectory() as workspace, patch.dict("os.environ", {"TMUX": ""}):
            project = Path(workspace) / "project"
            project.mkdir()
            run.return_value.returncode = 1
            launch_session(project)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(
                [(cmd[cmd.index("-n") + 1], cmd[-1]) for cmd in commands if cmd[1] == "new-window"],
                [("scans", project), ("proxy", Path("/tmp")), ("vpn", Path.home() / "Downloads")],
            )
            self.assertFalse(any(cmd[1] == "split-window" for cmd in commands))
            self.assertEqual(
                new_session.call_args.args[0][:5],
                ["tmux", "source-file", TMUX_CONFIG, ";", "new-session"],
            )
            self.assertIn(["tmux", "select-window", "-t", "$1:main"], commands)
            self.assertEqual(commands[-1], ["tmux", "attach-session", "-t", "$1"])
            self.assertIn("main", new_session.call_args.args[0])

            run.reset_mock()
            run.return_value.returncode = 0
            with patch.dict("os.environ", {"TMUX": "existing"}):
                launch_session(project)
            new_session.assert_called_once()
            self.assertEqual(run.call_count, 3)
            self.assertEqual(run.call_args_list[1].args[0], ["tmux", "source-file", TMUX_CONFIG])
            self.assertEqual(run.call_args.args[0], ["tmux", "switch-client", "-t", "=project"])

    @patch("annexes.tmux.subprocess.check_output", return_value=b"\x1b[38;5;123mtext\x1b[0m")
    def test_history_captures_calling_pane_without_ansi(self, capture):
        with patch.dict("os.environ", {"TMUX": "session", "TMUX_PANE": "%4"}):
            self.assertEqual(pane_contents(history=True), b"text")
        capture.assert_called_once_with(["tmux", "capture-pane", "-p", "-t", "%4", "-S", "-"])

    @patch("annexes.tmux.subprocess.check_output", return_value=b"\ntext  \n\n   \n" + b"\n" * 33)
    def test_visible_capture_trims_only_trailing_blank_lines(self, capture):
        with patch.dict("os.environ", {"TMUX": "session", "TMUX_PANE": "%4"}):
            self.assertEqual(pane_contents(), b"\ntext  \n")
            self.assertEqual(pane_contents(history=True), capture.return_value)

    @patch("annexes.tmux.shutil.which", return_value="/usr/bin/spectacle")
    @patch("annexes.tmux.pane_contents", return_value=b"terminal")
    def test_evidence_links_only_to_saved_files(self, capture, which):
        for screenshot, payload in (
            (True, b"\x89PNG\r\n\x1a\nfixture"),
            (True, b""),
            (False, b""),
        ):
            with self.subTest(screenshot=screenshot, payload=payload):
                with tempfile.TemporaryDirectory() as workspace, patch.dict(
                    "os.environ", {"XDG_CURRENT_DESKTOP": "KDE"}
                ), patch("annexes.tmux.subprocess.run") as run:
                    project = Path(workspace)

                    def screenshot_command(command, **kwargs):
                        self.assertEqual(command[:5], ["spectacle", "-b", "-n", "-f", "-o"])
                        command[-1].write_bytes(payload)
                        return subprocess.CompletedProcess(command, 0)

                    run.side_effect = screenshot_command
                    directory, entry = save_evidence(
                        project, "Baseline state", "optional", screenshot=screenshot
                    )
                    self.assertIn("Baseline state", entry)
                    self.assertIn("optional", entry)
                    self.assertIn("evidence/Baseline%20state/", entry)
                    self.assertEqual(directory, project / "evidence" / "Baseline state")
                    terminal, = directory.glob("*.txt")
                    self.assertEqual(terminal.read_bytes(), b"terminal")
                    self.assertEqual("![Screenshot]" in entry, bool(payload))
                    self.assertEqual(len(list(directory.glob("*.png"))), int(bool(payload)))
                    self.assertEqual(run.call_count, int(screenshot))
