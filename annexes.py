#!/usr/bin/env python3
"""Manage Annexes project directories and the active-project symlink."""

import argparse
from contextlib import contextmanager
from datetime import datetime
import fcntl
import os
from pathlib import Path
import shutil
import stat
from subprocess import CalledProcessError
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile


from annexes_tmux import launch_session, save_capture, save_checkpoint


def project_name(value):
    if (
        value in {"", ".", "..", "archive", "template.zip"}
        or value.startswith(".")
        or "/" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise argparse.ArgumentTypeError(f"Invalid project name: {value!r}")
    return value


class Projects:
    def __init__(self):
        self.root = Path(os.environ.get("ANNEXES_BASE_DIR") or "~/anx").expanduser().resolve()
        self.current_link = Path(
            os.environ.get("ANNEXES_CURRENT_LINK") or "~/current"
        ).expanduser().absolute()

    @contextmanager
    def locked(self):
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def current_project(self):
        if not self.current_link.is_symlink():
            raise ValueError(f"No active project at {self.current_link}. Use init or link.")
        try:
            project = self.current_link.resolve(strict=True)
            project_name(project.name)
        except (FileNotFoundError, RuntimeError, argparse.ArgumentTypeError):
            raise ValueError(f"Invalid active project link: {self.current_link}") from None
        if project.parent != self.root or not project.is_dir():
            raise ValueError(f"Active project must be a directory directly under {self.root}")
        return project

    def check_link(self):
        if self.current_link.exists() and not self.current_link.is_symlink():
            raise ValueError(f"{self.current_link} exists and is not a symlink")

    def set_current(self, project):
        self.check_link()
        with TemporaryDirectory(dir=self.current_link.parent) as staging:
            link = Path(staging) / "current"
            link.symlink_to(project, target_is_directory=True)
            link.replace(self.current_link)

    def list(self):
        try:
            current = self.current_project()
        except ValueError:
            current = None
        if self.root.exists():
            for project in sorted(self.root.iterdir()):
                try:
                    project_name(project.name)
                except argparse.ArgumentTypeError:
                    continue
                if project.is_dir() and not project.is_symlink():
                    print(project.name + (" *" if project == current else ""))

    def create(self, args):
        project = self.root / args.name
        with self.locked():
            if not args.no_relink:
                self.check_link()
            if project.is_symlink() or (project.exists() and not project.is_dir()):
                raise ValueError(f"{project} is not a project directory")
            if project.exists() and not args.force:
                raise ValueError(f"{project} already exists. Use --force.")
            with TemporaryDirectory(dir=self.root, prefix=".annexes-") as staging:
                staged = Path(staging) / "project"
                staged.mkdir()
                self.populate(staged, args.command)
                if project.exists():
                    merge_missing(staged, project)
                else:
                    staged.rename(project)
            if not args.no_relink:
                self.set_current(project)
        print(f"Project ready → {project}")

    def populate(self, project, command):
        template = self.root / "template.zip"
        if command == "pen" and template.is_file():
            with ZipFile(template) as bundle:
                for member in bundle.infolist():
                    if stat.S_ISLNK(member.external_attr >> 16):
                        raise ValueError(f"Template contains a symlink: {member.filename}")
                bundle.extractall(project)
            return
        if command == "pen":
            print("Template missing. Creating a standard project.", file=sys.stderr)
        for directory in ("logs/term", "assets", "tmp", "loot"):
            (project / directory).mkdir(parents=True)
        (project / "scope.txt").write_text("\n", encoding="utf-8")
        (project / "notes.md").write_text("# Notes\n", encoding="utf-8")

    def archive(self, project):
        archive_dir = self.root / "archive"
        if archive_dir.is_symlink():
            raise ValueError(f"Archive directory must not be a symlink: {archive_dir}")
        archive_dir.mkdir(exist_ok=True)
        destination = archive_dir / f"{project.name}_{datetime.now():%Y%m%d}.zip"
        with TemporaryDirectory(dir=archive_dir) as staging:
            staged = Path(staging) / destination.name
            with ZipFile(staged, "w", compression=ZIP_DEFLATED) as bundle:
                for directory, subdirs, files in os.walk(project, onerror=raise_error):
                    folder = Path(directory)
                    subdirs[:] = sorted(
                        name for name in subdirs
                        if name not in {"tmp", ".obsidian", ".trash"}
                        and not (folder / name).is_symlink()
                    )
                    bundle.write(folder, folder.relative_to(self.root))
                    for name in sorted(files):
                        path = folder / name
                        if not path.is_symlink() and path.is_file():
                            bundle.write(path, path.relative_to(self.root))
            staged.replace(destination)
        print(f"Archive created → {destination}")


def raise_error(error):
    raise error


def merge_missing(source, destination):
    for item in source.iterdir():
        target = destination / item.name
        if target.is_symlink():
            continue
        if item.is_dir():
            if not target.exists():
                item.rename(target)
            elif target.is_dir():
                merge_missing(item, target)
        elif not target.exists():
            with target.open("xb") as output, item.open("rb") as contents:
                shutil.copyfileobj(contents, output)


def append(project, filename, text):
    path = project / filename
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o666)
    with os.fdopen(fd, "a", encoding="utf-8") as output:
        output.write(text)


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="command")
    for command, help_text in (
        ("init", "Create a standard project"),
        ("pen", "Create a project from the configured ZIP template"),
    ):
        sub = commands.add_parser(command, help=help_text, allow_abbrev=False)
        sub.add_argument("name", type=project_name)
        sub.add_argument("-f", "--force", action="store_true", help="Fill in missing files")
        sub.add_argument("--no-relink", action="store_true")
    commands.add_parser("link", help="Select an existing project").add_argument(
        "name", type=project_name
    )
    commands.add_parser("list", help="List projects (* = current)")
    commands.add_parser("note", help="Append a timestamped note").add_argument("text", nargs="+")
    commands.add_parser("scope", help="Append a scope item").add_argument("item")
    commands.add_parser("archive", help="Archive the current project")
    commands.add_parser("tmux", help="Open the project tmux session")
    commands.add_parser("cap", help="Save the visible pane").add_argument("name", nargs="?")
    commands.add_parser("hist", help="Save the full pane history")
    check = commands.add_parser("check", help="Save a named checkpoint", allow_abbrev=False)
    check.add_argument("--no-screenshot", action="store_true", help="Save only the terminal capture")
    check.add_argument("name")
    check.add_argument("note", nargs="*", help="Optional note text")
    return cli


def main():
    cli = parser()
    args = cli.parse_args()
    if args.command is None:
        cli.print_help()
        return 0
    try:
        projects = Projects()
        if args.command in {"init", "pen"}:
            projects.create(args)
        elif args.command == "list":
            projects.list()
        elif args.command == "link":
            project = projects.root / args.name
            if project.is_symlink() or not project.is_dir():
                raise ValueError(f"Project directory does not exist: {project}")
            with projects.locked():
                projects.set_current(project)
            print(f"Current project → {project}")
        elif args.command in {"tmux", "cap", "hist", "check"}:
            project = projects.current_project()
            if args.command == "tmux":
                launch_session(project)
            elif args.command == "check":
                entry = save_checkpoint(
                    project, args.name, " ".join(args.note), screenshot=not args.no_screenshot
                )
                with projects.locked():
                    append(project, "notes.md", entry)
                print(f"Checkpoint saved → {project / 'logs' / 'checkpoints'}")
            else:
                save_capture(project, getattr(args, "name", None), history=args.command == "hist")
        else:
            project = projects.current_project()
            with projects.locked():
                if args.command == "note":
                    text = " ".join(args.text)
                    if not text.strip():
                        raise ValueError("Note text required")
                    append(project, "notes.md", f"\n- **{datetime.now():%F %H:%M}**: {text}\n")
                    print("Note added")
                elif args.command == "scope":
                    if not args.item.strip():
                        raise ValueError("Scope item required")
                    append(project, "scope.txt", args.item + "\n")
                    print("Scope item added")
                else:
                    projects.archive(project)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, BadZipFile, RuntimeError, CalledProcessError) as error:
        print(f"annexes: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
