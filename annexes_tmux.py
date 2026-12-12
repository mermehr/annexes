"""Tmux layout, terminal captures, and desktop screenshots."""

from datetime import datetime
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import quote


ANSI_SEQUENCE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
SCREENSHOT_TOOLS = {
    "kde": ("spectacle", "-b", "-n", "-f", "-o"),
    "gnome": ("gnome-screenshot", "-f"),
    "xfce": ("xfce4-screenshooter", "-f", "-s"),
    "mate": ("mate-screenshot", "-f"),
}


def capture_name(value):
    if not value.strip() or value in {".", ".."} or "/" in value:
        raise ValueError("Use a nonempty filename without slashes")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Capture names cannot contain control characters")
    return value


def launch_session(project):
    name = project.name
    if ":" in name or "." in name:
        suffix = sha256(os.fsencode(name)).hexdigest()[:8]
        name = f"{name.replace(':', '_').replace('.', '_')}-{suffix}"
    target = f"={name}"
    exists = subprocess.run(
        ["tmux", "has-session", "-t", target], stderr=subprocess.DEVNULL
    ).returncode == 0
    if not exists:
        project_tmp = project / "tmp"
        project_tmp.mkdir(exist_ok=True)
        target = subprocess.check_output(
            ["tmux", "new-session", "-d", "-P", "-F", "#{session_id}",
             "-s", name, "-n", "main", "-c", project],
            text=True,
        ).strip()
        try:
            subprocess.run(
                ["tmux", "split-window", "-h", "-t", f"{target}:main", "-c", project],
                check=True,
            )
            windows = (
                ("scans", project, project),
                ("proxy", Path("/tmp"), project_tmp),
                ("vpn", Path.home() / "Downloads", None),
            )
            for window, directory, split_directory in windows:
                subprocess.run(
                    ["tmux", "new-window", "-d", "-t", f"{target}:",
                     "-n", window, "-c", directory],
                    check=True,
                )
                if split_directory is not None:
                    subprocess.run(
                        ["tmux", "split-window", "-h", "-t", f"{target}:{window}",
                         "-c", split_directory],
                        check=True,
                    )
            subprocess.run(["tmux", "select-window", "-t", f"{target}:main"], check=True)
        except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
            subprocess.run(["tmux", "kill-session", "-t", target], check=False)
            raise
    action = "switch-client" if os.environ.get("TMUX") else "attach-session"
    subprocess.run(["tmux", action, "-t", target], check=True)


def pane_contents(history=False):
    if not os.environ.get("TMUX"):
        raise ValueError("Run this command inside tmux")
    command = ["tmux", "capture-pane", "-p"]
    if pane := os.environ.get("TMUX_PANE"):
        command.extend(("-t", pane))
    if history:
        command.extend(("-S", "-"))
    return ANSI_SEQUENCE.sub(b"", subprocess.check_output(command))


def save_capture(project, name=None, *, history=False):
    if not history and name is None:
        if not sys.stdin.isatty():
            raise ValueError("Supply a capture name with cap NAME")
        name = input("Enter a file name: ")
    timestamp = datetime.now()
    if history:
        filename = f"{timestamp:%F-%H%M%S}_history.txt"
    else:
        filename = f"{capture_name(name)}{timestamp:%Y-%m-%d}_pane.txt"
    data = pane_contents(history)
    directory = project / "logs" / "term"
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / filename
    with TemporaryDirectory(dir=directory) as staging:
        staged = Path(staging) / filename
        staged.write_bytes(data)
        staged.replace(destination)
    print(f"Capture saved → {destination}")


def save_screenshot(path):
    desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
    command = next((SCREENSHOT_TOOLS[name] for name in desktops if name in SCREENSHOT_TOOLS), None)
    if command is None or shutil.which(command[0]) is None:
        print("Screenshot skipped. No supported desktop screenshot tool found.", file=sys.stderr)
        return False
    try:
        result = subprocess.run([*command, path], timeout=30)
        if result.returncode == 0 and path.is_file():
            with path.open("rb") as image:
                if image.read(8) == b"\x89PNG\r\n\x1a\n" and image.read(1):
                    return True
    except (OSError, subprocess.TimeoutExpired):
        pass
    print("Screenshot was not saved. Keeping the terminal capture.", file=sys.stderr)
    return False


def save_checkpoint(project, name, note, *, screenshot):
    name = capture_name(name)
    data = pane_contents()
    timestamp = datetime.now()
    directory = project / "logs" / "checkpoints"
    directory.mkdir(parents=True, exist_ok=True)
    stem = f"{timestamp:%m-%d-%H%M%S-%f}-{name}"
    with TemporaryDirectory(dir=directory) as staging:
        staging = Path(staging)
        terminal = staging / f"{stem}.txt"
        terminal.write_bytes(data)
        screenshot_path = staging / f"{stem}.png"
        artifacts = [("Term Capture", terminal)]
        if screenshot and save_screenshot(screenshot_path):
            artifacts.append(("Screenshot", screenshot_path))
        links = []
        for label, artifact in artifacts:
            saved = artifact.replace(directory / artifact.name)
            markdown_path = quote(saved.relative_to(project).as_posix())
            prefix = "!" if label == "Screenshot" else ""
            links.append(f"{prefix}[{label}]({markdown_path})")
    description = name + (f" — {note}" if note else "")
    return f"\n- **{timestamp:%m-%d-%H%M%S}**: {description} {' '.join(links)}\n"
