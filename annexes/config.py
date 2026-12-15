"""Resolve the CLI's configuration without changing the filesystem."""

from dataclasses import dataclass
import os
from pathlib import Path
import tomllib


ASSETS = Path(__file__).parent / "assets"
TMUX_CONFIG = ASSETS / "annexes.tmux.conf"
TEMPLATE = ASSETS / "template.zip"


def safe_recon_name(value):
    """Validate a single recon target directory name without path traversal."""
    if (
        not value
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError(f"Invalid recon directory name: {value!r}")
    return value


@dataclass(frozen=True)
class Settings:
    config_path: Path
    base_dir: Path
    current_link: Path
    tmux_config: Path
    editors: tuple[str, ...]
    http_port: int
    http_bind: str | None


def load_settings(config=None, *, base_dir=None, current_link=None):
    config_home = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    requested = config or os.environ.get("ANNEXES_CONFIG")
    path = Path(requested or Path(config_home) / "annexes" / "config.toml").expanduser().absolute()
    try:
        with path.open("rb") as source:
            values = tomllib.load(source)
    except FileNotFoundError:
        if requested:
            raise
        values = {}
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{path}: {error}") from error

    allowed = {"base_dir", "current_link", "tmux_config", "editors", "http_port", "http_bind"}
    unknown = values.keys() - allowed
    if unknown:
        raise ValueError(f"{path}: unknown setting(s): {', '.join(sorted(unknown))}")

    def setting(key, default):
        return os.environ.get(f"ANNEXES_{key.upper()}") or values.get(key, default)

    def configured_path(key, default, flag=None):
        env = os.environ.get(f"ANNEXES_{key.upper()}")
        raw = flag or env or values.get(key, default)
        if not isinstance(raw, (str, Path)) or not raw:
            raise ValueError(f"{path}: {key} must be a nonempty path")
        configured = Path(raw).expanduser()
        if flag is None and not env and key in values:
            configured = path.parent / configured
        return configured.absolute()

    editors = setting("editors", ["code", "typora", "vnote"])
    if isinstance(editors, str) and os.environ.get("ANNEXES_EDITORS"):
        editors = [part.strip() for part in editors.split(",")]
    if not isinstance(editors, list) or not editors or not all(
        isinstance(editor, str) and editor.strip() for editor in editors
    ):
        raise ValueError(f"{path}: editors must be a nonempty list of executable names")
    port = setting("http_port", 8000)
    if isinstance(port, str) and port.isascii() and port.isdecimal() and len(port) <= 5:
        port = int(port)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError(f"{path}: http_port must be an integer from 1 to 65535")
    bind = setting("http_bind", None)
    if bind is not None and (not isinstance(bind, str) or not bind.strip()):
        raise ValueError(f"{path}: http_bind must be a nonempty address")

    return Settings(
        path,
        configured_path("base_dir", "~/anx", base_dir).resolve(),
        configured_path("current_link", "~/current", current_link),
        configured_path("tmux_config", TMUX_CONFIG),
        tuple(editors), port, bind,
    )
