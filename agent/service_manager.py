"""Service lifecycle used by the installer and the in-place updater."""

AGENT_UNIT = "exitflow-agent.service"

RESTART_TIMEOUT = 120


def restart(command):
    """Restart management without scheduling its PartOf VPN units."""
    command("systemctl", "--job-mode=ignore-dependencies", "restart", AGENT_UNIT,
            live=True, timeout=RESTART_TIMEOUT)


def status(command):
    return command(
        "systemctl", "show", AGENT_UNIT, "--no-pager",
        "--property=ActiveState,SubState,Result,Job",
        check=False, timeout=5,
    ).stdout.strip()


def exit_diagnostics(command, node_id):
    unit = f"exitflow-exit@{node_id}.service"
    result = command("systemctl", "show", "--no-pager",
                     "--property=LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainCode,ExecMainStatus",
                     "--", unit, check=False, timeout=5)
    fields = dict(line.split("=", 1) for line in (result.stdout or "").splitlines() if "=" in line)
    return fields


def exit_journal(command, node_id):
    result = command("journalctl", "--boot", "--no-pager", "--output=cat", "--lines=25",
                     "--unit", f"exitflow-exit@{node_id}.service", check=False, timeout=5)
    return (result.stdout or result.stderr or "").splitlines()


def exit_statuses(command, ids):
    """Read active and enablement state for the whole inventory in one request."""
    if not ids:
        return {}
    units = {f"exitflow-exit@{node_id}.service": node_id for node_id in ids}
    result = command("systemctl", "show", "--no-pager", "--property=Id,ActiveState,UnitFileState,Result,ExecMainStatus",
                     "--", *units, check=False)
    statuses = {}
    for block in (result.stdout or "").strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        node_id = units.get(fields.get("Id"))
        if node_id:
            statuses[node_id] = {
                "active": fields.get("ActiveState") in {"active", "reloading"},
                "transitioning": fields.get("ActiveState") in {"activating", "deactivating"},
                "enabled": fields.get("UnitFileState") in {
                    "enabled", "enabled-runtime", "static", "indirect", "generated", "transient", "alias"
                },
                "result": fields.get("Result", ""),
                "exit_status": fields.get("ExecMainStatus", ""),
            }
    return statuses
