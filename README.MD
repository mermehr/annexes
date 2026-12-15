# Annexes

Annexes manages project directories, tmux sessions, evidence captures, file sharing, and offline reports on Linux.

## Install and run

Use Python 3.11 or newer on Linux. Install directly from GitHub with one of the following commands.

```sh
uv tool install git+https://github.com/mermehr/annexes.git
# or
pipx install git+https://github.com/mermehr/annexes.git
```

For pip, use a virtual environment.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install git+https://github.com/mermehr/annexes.git
```

Both `anx` and `annexes` run the same CLI. Run `anx --help` for the command list and `anx <command> --help` for options. From a source checkout, `./annexes.sh` delegates directly to the same Python CLI.

```sh
anx doctor
anx init demo
anx note 'Started baseline review'
anx tmux
anx evidence --no-screenshot Baseline 'First capture'
anx archive
```

`init` creates `logs/term`, `assets`, `tmp`, `loot`, and `evidence` along with `notes.md` and `scope.txt`. `pen` uses `template.zip` in the project root when present and otherwise uses the bundled template. Both commands accept `--force` to fill in missing files and `--no-relink` to leave the active project alone.

Archives are written to `archive/<project>_<YYYYMMDD>.zip` under the project root. A successful rerun on the same day replaces the previous snapshot. Archives skip `tmp`, `.obsidian`, and `.trash` directories, symlinks, and special files.

## Configuration

The optional TOML file lives at `$XDG_CONFIG_HOME/annexes/config.toml`, with `~/.config` as the default config home. Use `anx --config FILE` or `ANNEXES_CONFIG` to choose another file.

```toml
base_dir = "~/anx"
current_link = "~/current"
editors = ["code", "typora", "vnote"]
http_port = 8000
# Optional overrides
# http_bind = "127.0.0.1"
# tmux_config = "./annexes.tmux.conf"
```

Command-line options take precedence over environment variables, then TOML, then built-in defaults. Global flags `--base-dir` and `--current-link` go before the subcommand. Environment overrides are `ANNEXES_BASE_DIR`, `ANNEXES_CURRENT_LINK`, `ANNEXES_EDITORS` (comma-separated), `ANNEXES_HTTP_PORT`, `ANNEXES_HTTP_BIND`, and `ANNEXES_TMUX_CONFIG`. Relative paths in TOML are relative to the file. Relative paths supplied on the command line or in the environment are relative to the working directory. The active-project symlink must point to an existing project directory directly under the project root.

`anx doctor` shows effective settings, active-project status, and available executables. It makes no changes.

## Desktop and system commands

The package has no Python runtime dependencies. Optional system tools include `tmux`, an editor, a supported desktop screenshot utility, `ip` (iproute2), `sudo`, Impacket's `smbserver.py`, FreeRDP 3, `timedatectl`, and `ntpdate`.

`tmux` creates one pane each in the `main`, `scans`, `proxy`, and `vpn` windows. It loads the bundled config or a file selected with `anx tmux --tmux-config FILE`. Its global settings and bindings apply to every session on the same tmux server. With the Ctrl+A prefix, press `|` to split left/right, `-` to split top/bottom, or `?` to see both bindings. New panes start in the current pane's directory.

Run `cap`, `hist`, and `evidence` from inside tmux. For example, `./annexes.sh evidence "Before changes" "Saved the baseline"` captures the visible pane and attempts a full-screen screenshot using Spectacle, GNOME Screenshot, Xfce Screenshooter, or MATE Screenshot. It saves the files under `evidence/Before changes/`. The note links to the files actually saved. Use `--no-screenshot` before the name for a terminal-only capture. Reusing a name adds timestamped files to the same directory. Existing captures under `logs/checkpoints/` keep their paths.

`serve` and `serve http` default to the active project's `tmp/` directory on port 8000, bound to the address reported by `ip` unless overridden in configuration. Use `serve http -p 8080 -d ./public` to choose a port and directory, or add `--bind 127.0.0.1` for local-only HTTP. Ports below 1000 use `sudo`. An explicit directory works without an active project.

`serve smb` uses `sudo smbserver.py -smb2support` to share the working directory as `neverlook`. Use `serve smb -d ./public` to share another directory. SMB uses its standard port.

`host` updates an exact hostname in `/etc/hosts` and preserves unrelated aliases and comments.

`rdp <host> -u USER [-p PASSWORD | -H HASH] [-d DOMAIN] [-s MODE]` uses FreeRDP 3 and shares the active project's `tmp/` as `neverlook`. Omit `-p` and `-H` for a hidden password prompt, or use `-H` for pass-the-hash (`/pth:`, accepting either a 32-character NT hash or `LM:NT` and defaulting `-s` to `nla`). Use `-d` to supply a Windows domain separately from the username. Use `-s` to select `rdp`, `tls`, `nla`, `ext`, or `aad`.

`sync <ip>` uses `ntpdate` for a one-shot clock update. A successful sync leaves automatic NTP disabled. Use `sync --restore` or `sync` to re-enable it. A failed one-shot sync restores automatic NTP if it was previously enabled.

`scan <target> [-u|--udp]` runs a two-stage Nmap scan under `recon/<target>/scans/`, checks for redirects/NFS/SMB/web services, and optionally invokes `webenum`.

`webenum <target> [--all|--whatweb|--wafw00f|--go]` runs web discovery tools into `recon/<host>/scans/` (or the `scan` target directory when invoked from `scan`) and reports tool failures on stderr.

`rev <type> [lhost] <lport> [--b64|--url]` generates reverse-shell commands and payloads (`rev list` shows available types).

Run the regression tests with `python3 -m unittest discover -s tests -v`.

## Offline reports

`anx scan-report <target>` inspects `recon/<target>/scans/` in the active project, lists available and missing scans (`fullscan.xml`, `detailed.xml`, `udp-100.xml`, `whatweb.txt`, `wafw00f.txt`, `gobuster_anx.txt`, plus extra files such as `nfs_shares.txt`), and renders all saved Nmap and web-enumeration results. You can also pass a scans directory or an individual Nmap XML file (`anx scan-report report.xml`) without an active project. Host summaries show recorded DNS names, OS fingerprints and NTLM build versions, SMB signing and protocol dialects, clock skew, and HTTP redirects with their source ports. The service column distinguishes port-based guesses from probed services when the XML records the method. Output uses plain text when redirected.

When `scan` finishes, it saves a plain-text `recon/<target>/scan-report.log` and a standalone `scan-report.html` alongside the scans directory. Each run replaces both snapshots using the files currently in that directory, which can include older results. The report prefers Enum4linux JSON and skips its companion YAML. Use `NO_COLOR=1` to disable terminal colors.

`scan-report` also works through `python3 -m annexes` and `./annexes.sh`.
