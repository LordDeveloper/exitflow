"""Service lifecycle used by the installer and the in-place updater."""

AGENT_UNIT = "exitflow-agent.service"

# An Agent restart includes ordered shutdown of the VPN units (30s),
# management start (30s) and dependent VPN start (45s).
RESTART_TIMEOUT = 120


def restart(command):
    """Wait for systemd's restart transaction and stream progress to the operator."""
    command("systemctl", "restart", AGENT_UNIT, live=True, timeout=RESTART_TIMEOUT)


def status(command):
    return command(
        "systemctl", "show", AGENT_UNIT, "--no-pager",
        "--property=ActiveState,SubState,Result,Job",
        check=False, timeout=5,
    ).stdout.strip()
