"""Managed WireGuard parent optimization settings and bundled script installation."""

from pathlib import Path
import os


FIELDS = {"mss_enabled", "mss_value", "block_quic"}
DEFAULTS = {"mss_enabled": False, "mss_value": 1240, "block_quic": False}


def supported(node):
    return node.get("kind") == "interface" and node.get("protocol") == "wireguard"


def settings(data, *, allowed=True, creating=False):
    if FIELDS.intersection(data) and not allowed:
        raise ValueError("WireGuard optimization requires a managed server WireGuard interface.")
    for field in ("mss_enabled", "block_quic"):
        if field in data and type(data[field]) is not bool:
            raise ValueError(f"{field} must be a boolean.")
    if "mss_value" in data and (type(data["mss_value"]) is not int or not 536 <= data["mss_value"] <= 65495):
        raise ValueError("mss_value must be an integer between 536 and 65495.")
    defaults = {**DEFAULTS, **({"mss_enabled": True, "block_quic": True} if creating else {})}
    return {key: data.get(key, value) for key, value in defaults.items()}


def install(root, write):
    directory = root / "scripts"
    target = directory / "wg-optimize.sh"
    if root.is_symlink() or directory.is_symlink() or target.is_symlink():
        raise ValueError("Refusing to install the optimization script through a symlink.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(directory, 0, 0)
    directory.chmod(0o700)
    # Atomic replacement creates a root-owned file when the root agent installs it.
    write(target, Path(__file__).with_name("scripts").joinpath("wg-optimize.sh").read_text(encoding="ascii"), 0o755)
    return target
