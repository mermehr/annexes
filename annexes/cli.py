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


from annexes.config import TEMPLATE, load_settings
from annexes.recon import generate_payload, run_web_enum, scan_target
from annexes.reports import scan_report
from annexes.system import (
    add_host, connect_rdp, local_address, open_editor, serve_http, serve_smb, sync_clock,
)
from annexes.tmux import SCREENSHOT_TOOLS, launch_session, save_capture, save_evidence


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
    def __init__(self, settings):
        self.root = settings.base_dir
        self.current_link = settings.current_link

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
        (project / "evidence").mkdir()
        template = self.root / "template.zip"
        if command == "pen":
            if not template.exists():
                template = TEMPLATE
            with ZipFile(template) as bundle:
                for member in bundle.infolist():
                    if stat.S_ISLNK(member.external_attr >> 16):
                        raise ValueError(f"Template contains a symlink: {member.filename}")
                bundle.extractall(project)
            return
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


def port_number(value):
    try:
        port = int(value)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be an integer from 1 to 65535")
    return port


def serve_mode(value):
    if value in {"http", "smb"}:
        return value
    try:
        return port_number(value)
    except argparse.ArgumentTypeError:
        raise argparse.ArgumentTypeError("Expected http, smb, or a port from 1 to 65535") from None


def start_server(args, settings):
    if args.mode == "smb":
        if args.port is not None or args.bind is not None:
            raise ValueError("SMB accepts only the directory option")
        serve_smb(args.directory or Path.cwd())
        return

    if isinstance(args.mode, int) and args.port is not None:
        raise ValueError("Specify the HTTP port once")
    port = args.port or (args.mode if isinstance(args.mode, int) else settings.http_port)
    directory = args.directory
    if directory is None:
        directory = Projects(settings).current_project() / "tmp"
        if directory.is_symlink():
            raise ValueError(f"Serving requires a real directory: {directory}")
        directory.mkdir(exist_ok=True)
    serve_http(directory, port, args.bind or settings.http_bind)


def doctor(settings, projects):
    print(f"Configuration: {settings.config_path} ({'loaded' if settings.config_path.is_file() else 'defaults'})")
    print(f"Project root: {projects.root}")
    print(f"Current link: {projects.current_link}")
    try:
        print(f"Active project: {projects.current_project()}")
    except (OSError, ValueError) as error:
        print(f"Active project: {error}")
    print(f"HTTP: {settings.http_bind or 'automatic address'}:{settings.http_port}")
    print(f"tmux config: {settings.tmux_config} ({'available' if settings.tmux_config.is_file() else 'missing'})")
    print(f"Editors: {', '.join(settings.editors)}")
    tools = dict.fromkeys((
        "tmux", "ip", "sudo", "xfreerdp3", "timedatectl", "ntpdate", "smbserver.py",
        "nmap", "whatweb", "wafw00f", "gobuster", "enum4linux-ng", "showmount",
        *settings.editors, *(command[0] for command in SCREENSHOT_TOOLS.values()),
    ))
    for tool in tools:
        print(f"  {tool}: {shutil.which(tool) or 'missing'}")


def parser():
    cli = argparse.ArgumentParser(
        prog="anx", description=__doc__, allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  anx init demo\n"
            "  anx evidence --no-screenshot Baseline 'First capture'\n"
            "  anx serve http -p 8080 --bind 127.0.0.1\n"
            "  anx scan-report report.xml"
        ),
    )
    cli.add_argument("--config", type=Path, help="Read settings from this TOML file")
    cli.add_argument("--base-dir", type=Path, help="Override the project root")
    cli.add_argument("--current-link", type=Path, help="Override the active project symlink")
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
    commands.add_parser("doctor", help="Show effective settings and available tools")
    commands.add_parser("list", help="List projects (* = current)")
    commands.add_parser("note", help="Append a timestamped note").add_argument("text", nargs="+")
    commands.add_parser("scope", help="Append a scope item").add_argument("item")
    commands.add_parser("archive", help="Archive the current project")
    tmux = commands.add_parser("tmux", help="Open the project tmux session")
    tmux.add_argument("--tmux-config", type=Path, help="Override the tmux settings file")
    commands.add_parser("cap", help="Save the visible pane").add_argument("name", nargs="?")
    commands.add_parser("hist", help="Save the full pane history")
    evidence = commands.add_parser(
        "evidence", aliases=["check"], help="Save named evidence", allow_abbrev=False
    )
    evidence.add_argument("--no-screenshot", action="store_true", help="Save only the terminal capture")
    evidence.add_argument("name")
    evidence.add_argument("note", nargs="*", help="Optional note text")
    commands.add_parser("edit", help="Open the current project in an editor")
    commands.add_parser("ip", help="Show the selected local IPv4 address")
    host = commands.add_parser("host", help="Add or update an /etc/hosts mapping")
    host.add_argument("address")
    host.add_argument("hostname")
    server = commands.add_parser("serve", help="Share files over HTTP or SMB", allow_abbrev=False)
    server.add_argument(
        "mode", nargs="?", type=serve_mode, metavar="{http,smb,PORT}", default="http",
        help="Protocol (default: http). A positional HTTP port is also accepted.",
    )
    server.add_argument("-p", "--port", type=port_number, help="Override the configured HTTP port (built-in default: 8000)")
    server.add_argument(
        "-d", "--directory", type=Path,
        help="Directory to share (default: project tmp for HTTP, working directory for SMB)",
    )
    server.add_argument("--bind", metavar="ADDRESS", help="Override the HTTP bind address")
    rdp = commands.add_parser("rdp", help="Open a Remote Desktop connection", allow_abbrev=False)
    rdp.add_argument("target", help="Host or IP, optionally with a port")
    rdp.add_argument("-u", "--user", help="Username")
    rdp_secret = rdp.add_mutually_exclusive_group()
    rdp_secret.add_argument("-p", "--password", help="Password (prompts if omitted)")
    rdp_secret.add_argument("-H", "--hash", help="NT password hash for pass-the-hash")
    rdp.add_argument("-d", "--domain", help="Windows domain")
    rdp.add_argument(
        "-s", "--security", choices=("rdp", "tls", "nla", "ext", "aad"),
        help="Force a FreeRDP security mode",
    )
    rdp.add_argument("legacy_user", nargs="?", help=argparse.SUPPRESS)
    rdp.add_argument("legacy_password", nargs="?", help=argparse.SUPPRESS)
    sync = commands.add_parser("sync", help="Synchronize the local system clock", allow_abbrev=False)
    source = sync.add_mutually_exclusive_group()
    source.add_argument("server", nargs="?", metavar="IP", help="One-shot NTP server address")
    source.add_argument("--restore", action="store_true", help="Enable automatic NTP")
    scan_cmd = commands.add_parser("scan", help="Run two-stage Nmap recon on a target", allow_abbrev=False)
    scan_cmd.add_argument("target", help="Target IP or hostname")
    scan_cmd.add_argument("-u", "--udp", action="store_true", help="Also scan top 100 UDP ports (requires sudo)")
    webenum_cmd = commands.add_parser("webenum", help="Run web enumeration tools on a URL or host", allow_abbrev=False)
    webenum_cmd.add_argument("target", help="Host, host:port, or URL")
    webenum_cmd.add_argument("--all", action="store_true", help="Run all web enumeration tools non-interactively")
    webenum_cmd.add_argument("--whatweb", action="store_true", help="Run WhatWeb")
    webenum_cmd.add_argument("--wafw00f", action="store_true", help="Run WAFW00F")
    webenum_cmd.add_argument("--go", "--gobuster", dest="gobuster", action="store_true", help="Run Gobuster")
    rev = commands.add_parser("rev", help="Generate reverse shell payloads", allow_abbrev=False)
    rev.add_argument("type", nargs="?", default="list", help="Payload type (or 'list' to show available types)")
    rev.add_argument("target_args", nargs="*", metavar="[LHOST] LPORT", help="Listener IP (defaults to local address) and port")
    rev_encoding = rev.add_mutually_exclusive_group()
    rev_encoding.add_argument("--b64", action="store_true", help="Base64-encode the payload (UTF-16LE for PowerShell)")
    rev_encoding.add_argument("--url", action="store_true", help="URL-encode the payload")
    scan_report_cmd = commands.add_parser(
        "scan-report", help="Summarize saved Nmap and web-enumeration reports", allow_abbrev=False
    )
    scan_report_cmd.add_argument("target", help="Target IP/name, scans directory, or Nmap XML file")
    return cli


def main():
    cli = parser()
    args = cli.parse_args()
    if args.command is None:
        cli.print_help()
        return 0
    try:
        if args.command == "scan-report":
            def active_project():
                settings = load_settings(args.config, base_dir=args.base_dir, current_link=args.current_link)
                return Projects(settings).current_project()

            scan_report(args.target, project_getter=active_project)
            return 0
        if args.command == "ip":
            print(local_address())
            return 0
        if args.command == "host":
            add_host(args.address, args.hostname)
            return 0
        if args.command == "sync":
            sync_clock(args.server)
            return 0
        if args.command == "rev":
            if len(args.target_args) > 2:
                raise ValueError("Usage: anx rev <type> [LHOST] <LPORT> [--b64|--url]")
            if len(args.target_args) == 2:
                lhost, raw_port = args.target_args
            elif len(args.target_args) == 1:
                lhost, raw_port = None, args.target_args[0]
            else:
                lhost, raw_port = None, None
            lport = None
            if raw_port is not None:
                try:
                    lport = port_number(raw_port)
                except argparse.ArgumentTypeError as error:
                    raise ValueError(error) from None
            generate_payload(
                args.type, lhost, lport, encode_b64=args.b64, encode_url=args.url,
            )
            return 0
        settings = load_settings(args.config, base_dir=args.base_dir, current_link=args.current_link)
        projects = Projects(settings)
        if args.command == "scan":
            scan_target(projects.current_project(), args.target, udp=args.udp)
            return 0
        if args.command == "webenum":
            run_web_enum(
                projects.current_project(), args.target,
                run_all=args.all, whatweb=args.whatweb, wafw00f=args.wafw00f, gobuster=args.gobuster,
            )
            return 0
        if args.command == "serve":
            start_server(args, settings)
            return 0
        if args.command == "rdp":
            if args.legacy_user is not None:
                if (
                    args.legacy_password is None
                    or args.user is not None
                    or args.password is not None
                    or args.hash is not None
                ):
                    raise ValueError("Use -u USER [-p PASSWORD | -H HASH] or supply both legacy credentials")
                args.user, args.password = args.legacy_user, args.legacy_password
            if not args.user:
                raise ValueError("RDP requires a username (-u USER)")
            connect_rdp(
                projects.current_project(), args.target, args.user, args.password,
                args.security, domain=args.domain, password_hash=args.hash,
            )
            return 0
        if args.command == "doctor":
            doctor(settings, projects)
        elif args.command in {"init", "pen"}:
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
        elif args.command in {"tmux", "cap", "hist", "evidence", "check", "edit"}:
            project = projects.current_project()
            if args.command == "tmux":
                launch_session(project, (args.tmux_config or settings.tmux_config).expanduser().absolute())
            elif args.command in {"check", "evidence"}:
                directory, entry = save_evidence(
                    project, args.name, " ".join(args.note), screenshot=not args.no_screenshot
                )
                with projects.locked():
                    append(project, "notes.md", entry)
                print(f"Evidence saved → {directory}")
            elif args.command == "edit":
                open_editor(project, settings.editors)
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
