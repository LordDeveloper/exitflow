"""Host TCP controls for connections terminated by Linux."""

import re
from pathlib import Path

from agent import execution

FIELDS = {"tcp_bbr", "tcp_mtu_probing"}
PROC = Path("/proc/sys/net/ipv4")
CONF = Path("/etc/sysctl.d/91-exitflow-tcp.conf")
HEADER = "# Managed by ExitFlow\n"
ALGORITHM = re.compile(r"[a-zA-Z0-9_]+")


def read():
    return {
        "tcp_bbr": (PROC / "tcp_congestion_control").read_text().strip() == "bbr",
        "tcp_mtu_probing": int((PROC / "tcp_mtu_probing").read_text().strip()),
    }


def apply(settings, command, write):
    if (("tcp_bbr" in settings and type(settings["tcp_bbr"]) is not bool)
            or ("tcp_mtu_probing" in settings and (type(settings["tcp_mtu_probing"]) is not int
                                                 or settings["tcp_mtu_probing"] not in (0, 1, 2)))):
        raise ValueError("Invalid host TCP optimization settings.")
    if CONF.is_symlink():
        raise ValueError("Refusing to overwrite a symlinked TCP settings file.")
    config = CONF.read_text() if CONF.is_file() else HEADER
    if not config.startswith(HEADER):
        raise ValueError("An existing file conflicts with the ExitFlow TCP settings file.")
    previous = re.search(r"^# Previous congestion control: ([a-zA-Z0-9_]+)$", config, re.M)
    fallback = previous[1] if previous and previous[1] != "bbr" else "cubic"
    persisted = dict(re.findall(r"^net\.ipv4\.(tcp_congestion_control|tcp_mtu_probing) = ([a-zA-Z0-9_]+)$",
                                config, re.M))
    changes = {}
    if "tcp_bbr" in settings:
        key = "tcp_congestion_control"
        current = (PROC / key).read_text().strip()
        if not ALGORITHM.fullmatch(current):
            raise ValueError("Invalid kernel TCP congestion control value.")
        if settings["tcp_bbr"] and current != "bbr":
            fallback = current
            available = PROC / "tcp_available_congestion_control"
            if "bbr" not in available.read_text().split():
                command("modprobe", "tcp_bbr", check=False, timeout=5)
            if "bbr" not in available.read_text().split():
                raise ValueError("BBR is unavailable in this Linux kernel.")
        changes[key] = (current, "bbr" if settings["tcp_bbr"] else fallback if current == "bbr" else current)
    if "tcp_mtu_probing" in settings:
        key = "tcp_mtu_probing"
        changes[key] = (str(int((PROC / key).read_text())), str(settings["tcp_mtu_probing"]))

    applied = []
    try:
        for key, (old, value) in changes.items():
            if old != value:
                applied.append((key, old))
                command("sysctl", "-w", f"net.ipv4.{key}={value}", timeout=5)
            persisted[key] = value
        write(CONF, HEADER + f"# Previous congestion control: {fallback}\n" +
              "".join(f"net.ipv4.{key} = {value}\n" for key, value in persisted.items()), 0o644)
    except BaseException:
        token = execution.current.set(None)
        try:
            for key, old in reversed(applied):
                command("sysctl", "-w", f"net.ipv4.{key}={old}", timeout=5)
        finally:
            execution.current.reset(token)
        raise
    return read()
