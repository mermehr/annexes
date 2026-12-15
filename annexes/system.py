"""Local system commands and project integrations."""

import fcntl
from getpass import getpass
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryFile


def open_editor(project, editors):
    for name in editors:
        if executable := shutil.which(name):
            subprocess.Popen(
                [executable, project],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            print(f"Opened {project} in {name}")
            return
    raise ValueError(f"No configured editor found: {', '.join(editors)}")


def local_address():
    if shutil.which("ip"):
        for interface in ("tun0", "eth0"):
            result = subprocess.run(
                ["ip", "-j", "-4", "address", "show", "dev", interface],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            if result.returncode == 0:
                for device in json.loads(result.stdout):
                    for address in device.get("addr_info", []):
                        if address.get("family") == "inet":
                            return address["local"]
    return "127.0.0.1"


def updated_hosts(contents, address, hostname):
    """Move a hostname to its own mapping while preserving other aliases."""
    address = ip_address(address)
    if getattr(address, "scope_id", None) is not None:
        raise ValueError("Use an IP address without a zone identifier")
    if not re.fullmatch(
        r"(?=.{1,253}\.?$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?",
        hostname,
    ):
        raise ValueError(f"Invalid hostname: {hostname!r}")

    key = hostname.lower().rstrip(".")
    lines = []
    found = False
    for line in contents.splitlines(keepends=True):
        entry, marker, comment = line.partition("#")
        fields = entry.split()
        if len(fields) < 2 or not any(alias.lower().rstrip(".") == key for alias in fields[1:]):
            lines.append(line)
            continue
        try:
            existing_address = ip_address(fields[0])
        except ValueError:
            lines.append(line)
            continue
        if existing_address == address and not found:
            lines.append(line)
            found = True
            continue
        aliases = [alias for alias in fields[1:] if alias.lower().rstrip(".") != key]
        if aliases:
            mapping = fields[0] + "\t" + " ".join(aliases)
            lines.append(f"{mapping} {marker}{comment}" if marker else f"{mapping}\n")
        elif marker:
            lines.append(marker + comment)

    result = "".join(lines)
    if found:
        return result
    separator = "\n" if result and not result.endswith("\n") else ""
    return f"{result}{separator}{address}\t{hostname}\n"


def add_host(address, hostname):
    path = Path("/etc/hosts")
    with path.open("rb") as existing:
        fcntl.flock(existing, fcntl.LOCK_EX)
        contents = existing.read().decode("utf-8", errors="surrogateescape")
        updated = updated_hosts(contents, address, hostname)
        if updated != contents:
            command = ["tee", "--", path]
            if os.geteuid() != 0:
                command[:0] = ["sudo", "--"]
            subprocess.run(
                command,
                input=updated.encode("utf-8", errors="surrogateescape"),
                stdout=subprocess.DEVNULL,
                check=True,
            )
    print(f"{address}\t{hostname}")


def share_directory(directory):
    directory = directory.expanduser().resolve()
    if not directory.is_dir():
        raise ValueError(f"Directory does not exist: {directory}")
    return directory


def serve_http(directory, port, bind):
    directory = share_directory(directory)
    command = [
        sys.executable, "-I", "-u", "-m", "http.server", str(port),
        "--bind", bind or local_address(), "--directory", directory,
    ]
    if port < 1000:
        command[:0] = ["sudo", "--"]
    subprocess.run(command, check=True)


def serve_smb(directory):
    directory = share_directory(directory)
    subprocess.run(
        ["sudo", "--", "smbserver.py", "-smb2support", "neverlook", directory],
        check=True,
    )


def normalize_nt_hash(value):
    """Strip an LM: prefix when an LM:NT pair is provided for FreeRDP /pth:."""
    match = re.fullmatch(r"[0-9a-fA-F]{32}:([0-9a-fA-F]{32})", value)
    return match.group(1) if match else value


def connect_rdp(project, target, username, password, security, *, domain=None, password_hash=None):
    client = shutil.which("xfreerdp3")
    if client is None:
        raise ValueError("xfreerdp3 is required for rdp")
    if password is not None and password_hash is not None:
        raise ValueError("Use either a password or a hash, not both")
    if password_hash is not None:
        secret_arg = f"/pth:{normalize_nt_hash(password_hash)}"
        security = security or "nla"
    elif password is not None:
        secret_arg = f"/p:{password}"
    else:
        if not sys.stdin.isatty():
            raise ValueError("Use -p or -H to supply credentials, or run rdp from a terminal")
        secret_arg = f"/p:{getpass('RDP password: ')}"

    directory = project / "tmp"
    if directory.is_symlink():
        raise ValueError(f"Drive sharing requires a real directory: {directory}")
    directory.mkdir(exist_ok=True)
    arguments = [
        f"/v:{target}", f"/u:{username}", secret_arg, "/dynamic-resolution",
        "+auto-reconnect", "+clipboard", f"/drive:neverlook,{directory}",
    ]
    if domain is not None:
        arguments.append(f"/d:{domain}")
    if security:
        arguments.append(f"/sec:{security}")
    if any(re.search(r"[\r\n\x00]", argument) for argument in arguments):
        raise ValueError("RDP arguments cannot contain newline or NUL characters")
    # FreeRDP reads one argument per line. Keep its stdin available for client prompts.
    with TemporaryFile() as options:
        options.write(os.fsencode("\n".join(arguments) + "\n"))
        options.seek(0)
        fd = options.fileno()
        subprocess.run([client, f"/args-from:fd:{fd}"], pass_fds=(fd,), check=True)


def sync_clock(server=None):
    set_ntp = ["sudo", "--", "timedatectl", "set-ntp"]
    if server is None:
        subprocess.run([*set_ntp, "true"], check=True)
        print("Automatic time synchronization enabled")
        return

    address = str(ip_address(server))
    if shutil.which("ntpdate") is None:
        raise ValueError("ntpdate is required for one-shot time synchronization")
    previous = subprocess.check_output(
        ["timedatectl", "show", "--property=NTP", "--value"], text=True
    ).strip()
    if previous not in {"yes", "no"}:
        raise RuntimeError(f"Could not determine whether automatic NTP is enabled: {previous!r}")
    if previous == "yes":
        subprocess.run([*set_ntp, "false"], check=True)
    try:
        subprocess.run(["sudo", "--", "ntpdate", "-u", address], check=True)
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        if previous == "yes":
            try:
                subprocess.run([*set_ntp, "true"], check=True)
            except (OSError, subprocess.CalledProcessError) as error:
                print(f"annexes: Failed to restore automatic NTP: {error}", file=sys.stderr)
        raise
    print(f"Time synced to {address}. Use sync --restore to enable automatic NTP.")
