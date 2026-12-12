# Annexes

>**Currently porting to python**

This is not a general purpose tool. It is hardcoded to my specific file structures and preferences. Do not run this blindly. Review the code and adapt the functions to fit your own environment.

## Overview

The script acts as a central manager for engagement/project directories. It handles:

- **Project Management:**
  - Stores projects under `~/anx` by default.
  - Creates `logs/term`, `assets`, `tmp`, and `loot` for standard projects, along with `notes.md` and `scope.txt`.
  - `pen` uses `~/anx/template.zip` when present and falls back to the standard layout. Copy the bundled ZIP there to enable it.
- **Tmux Integration:** Automates session creation, window layouts, and capturing pane history to log files.
- **Pentest Automation:** Wrappers for standard tasks like IP logging, file serving, and triggered scanning (nmap, nuclei, feroxbuster).

## Shell Environment

Run `./annexes.sh` from Bash or Zsh. The `init`, `pen`, `link`, `list`, `note`, `scope`, `archive`, `tmux`, `cap`, `hist`, and `check` commands also run directly via `python3 annexes.py`.

Set `ANNEXES_BASE_DIR` and `ANNEXES_CURRENT_LINK` to override the project root and the symlink path. They default to `~/anx` and `~/current`. The active project is the resolved directory that the symlink points to, directly under the project root. If your projects still live under `/opt/anx/projects`, set `ANNEXES_BASE_DIR=/opt/anx/projects` to keep using them.

Archives are written to `archive/<project>_<YYYYMMDD>.zip` under the project root. Each run takes a fresh snapshot and replaces an earlier archive for the same project and day. Archives skip `tmp`, `.obsidian`, and `.trash` directories, symlinks, and special files.

## Dependencies

The script relies on the following tools to function correctly. Without them, specific functions will fail.

- **Core:** `python3` (standard library only), `tmux` for session and capture commands
- **System:** `sudo`, `ip` (iproute2)
- **Optional screenshots:** The screenshot utility for your desktop session. Annexes recognizes Spectacle on KDE, GNOME Screenshot on GNOME, Xfce Screenshooter on Xfce, and MATE Screenshot on MATE.
- **Recon:** `nmap`, `feroxbuster`, `nikto`, `enum4linux-ng`, `onesixtyone`
- **Resources:** `seclists` (Expects `/usr/share/seclists` for wordlists)
- **Editors:** `vscode` (fallback: `typora`, `vnote`)
- **Shells:** `msfvenom`

## Usage

Check the script source for implementation details.

```bash
Usage:
  init [--force] [--no-relink] <name>     Create standard project
  pen  [--force] [--no-relink] <name>     Create pentest project (zip template)
  link <name>                             Link existing project to ~/current
  list                                    List projects (* = current)
  edit                                    Open current project in editor
  check [--no-screenshot] <name> [note]   Save a named checkpoint → logs/checkpoints/
  archive                                 Zip current project → archive/
  ip                                      Show VPN IP (tun0 fallback eth0)
  host <ip> <hostname>                    Add/update /etc/hosts entry
  serve [port]                            Python HTTP server in ./tmp
  scope <ip/range>                        Append to scope.txt
  note <text>                             Append timestamped line to notes.md
  tmux                                    Launch pre-configured tmux layout
  cap [name]                              Save visible pane → logs/term/
  hist                                    Save full scrollback → logs/term/
  scan [--udp] <ip> [name]                Deep nmap + smart follow-ups
  webenum <host:port|url> [flags]         Run web discovery tools (standalone)
  sync <ip>                               Sync time to DC, otherwise set-ntp true
  rdp <ip> <user> <pass>                  Quick xfreerdp with dynamic res
  rev <type> [lhost] <port>               Generate reverse shell / payload string
  rev list                                List available shells, payloads and options

Options:
  --force      Reuse existing directory and fill in missing files
  --no-relink  Create project without changing ~/current
  --udp [-u]   Add top-1000 UDP scan (with scan command)
```
