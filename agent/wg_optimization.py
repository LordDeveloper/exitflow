"""Managed WireGuard parent optimization settings and bundled script installation."""

import os
import re
from pathlib import Path
import stat


FIELDS = {"mss_enabled", "mss_value", "block_quic"}
DEFAULTS = {"mss_enabled": False, "mss_value": 1240, "block_quic": False}
PROFILE_FIELD = "optimization_profile"
PROFILES = {"balanced", "xbox", "speed", "lowMtu", "custom"}


def profile_matches(name, values):
    if name == "custom":
        return True
    if values["block_quic"]:
        return False
    if name == "speed":
        return not values["mss_enabled"]
    return (name in {"balanced", "xbox", "lowMtu"} and values["mss_enabled"]
            and values["mss_value"] == (1200 if name == "lowMtu" else 1240))



def supported(node):
    return node.get("kind") == "interface" and node.get("protocol") == "wireguard"


def interface_up(node_id):
    """Read the real administrative state of the managed Linux link."""
    if not re.fullmatch(r"ef[0-9a-f]{8}", node_id):
        return None
    try:
        return bool(int((Path("/sys/class/net") / node_id / "flags").read_text().strip(), 16) & 1)
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None


def settings(data, *, allowed=True, creating=False):
    if FIELDS.intersection(data) and not allowed:
        raise ValueError("WireGuard optimization requires a managed server WireGuard interface.")
    for field in ("mss_enabled", "block_quic"):
        if field in data and type(data[field]) is not bool:
            raise ValueError(f"{field} must be a boolean.")
    if "mss_value" in data and (type(data["mss_value"]) is not int or not 536 <= data["mss_value"] <= 65495):
        raise ValueError("mss_value must be an integer between 536 and 65495.")
    defaults = {**DEFAULTS, **({"mss_enabled": True} if creating else {})}
    return {key: data.get(key, value) for key, value in defaults.items()}


def install(root, write):
    target = root / "optimize.sh"
    if root.is_symlink() or target.is_symlink():
        raise ValueError("Refusing to install the optimization script through a symlink.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = Path(__file__).with_name("scripts").joinpath("wg-optimize.sh").read_text(encoding="ascii")
    contents = source.encode("ascii")
    try:
        current = target.stat()
        if (stat.S_ISREG(current.st_mode) and stat.S_IMODE(current.st_mode) == 0o755
                and current.st_uid == os.geteuid() and current.st_size == len(contents)
                and target.read_bytes() == contents):
            return target
    except FileNotFoundError:
        pass
    # Atomic replacement creates a root-owned file when the root agent installs it.
    write(target, source, 0o755)
    return target
