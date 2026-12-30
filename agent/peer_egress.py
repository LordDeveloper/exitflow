"""Inspect ownership and drift before rebuilding a managed peer's egress unit."""
import ipaddress
import json
import shlex

from agent.peer_diagnostics import option


def snapshot(run):
    def read(*args):
        value = run(*args, timeout=10).stdout
        rows = json.loads(value)
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("Invalid live routing snapshot; refusing egress repair.")
        return rows
    return {
        "rules": read("ip", "-j", "-4", "rule", "show"),
        "routes": read("ip", "-j", "-4", "route", "show", "table", "all"),
        "nat": [shlex.split(line) for line in run("iptables-save", "-t", "nat", timeout=10).stdout.splitlines()
                if line.startswith("-A POSTROUTING ")],
    }


def owned_protocol(value):
    return str(value) == "242"


def assess(live, node, path):
    """Only protocol-242 routes/rules may be removed by the peer service restart."""
    table, remote = node["table"], node["remote"] + "/32"
    table_rows = [r for r in live["routes"] if str(r.get("table")) == str(table)]
    priority_rows = [r for r in live["rules"] if r.get("priority") == table]
    def owned_rule(row):
        return (row.get("src") in (node["remote"], remote) and str(row.get("table")) == str(table) and
                owned_protocol(row.get("protocol")) and
                not any(k in row for k in ("fwmark", "fwmask", "iif", "oif", "not", "tos", "ipproto", "sport", "dport")) and
                row.get("dst", "all") in ("all", "0.0.0.0/0"))
    def owned_route(row):
        return (row.get("dst") == "default" and owned_protocol(row.get("protocol")) and
                row.get("dev") == path["interface"] and row.get("gateway", "") == path["gateway"] and
                not row.get("multipath") and row.get("type", "unicast") == "unicast")
    blockers, drift = [], []
    # A stale owned route on the previously recorded path is safe for ExecStopPost
    # to remove, but arbitrary routes sharing the same numeric table are not.
    if any(not (r.get("dst") == "default" and owned_protocol(r.get("protocol")) and
                r.get("dev") and not r.get("multipath") and r.get("type", "unicast") == "unicast") for r in table_rows):
        blockers.append("Routing table contains entries not owned by ExitFlow (protocol 242).")
    if len(table_rows) > 1:
        blockers.append("Multiple routing-table entries have ambiguous ownership; refusing repair.")
    if len(priority_rows) > 1:
        blockers.append("Duplicate routing-priority entries have ambiguous ownership; refusing repair.")
    if any(not owned_rule(r) for r in priority_rows):
        blockers.append("Routing priority is occupied by a foreign or qualified rule; it will not be deleted.")
    if len(priority_rows) != 1 or not any(owned_rule(r) for r in priority_rows):
        drift.append("Missing or duplicate ExitFlow source-policy rule.")
    if len(table_rows) != 1 or not any(owned_route(r) for r in table_rows):
        drift.append("Missing or stale ExitFlow routing-table default.")
    expected = [t for t in live["nat"] if option(t, "-s") in (node["remote"], remote) and
                option(t, "-o") == path["interface"] and option(t, "-j") == "SNAT" and
                option(t, "--to-source") == node["address"] and
                option(t, "--comment") == "ExitFlow Agent " + node["id"]]
    if not expected:
        drift.append("Missing peer-specific ExitFlow SNAT.")
    else:
        first = live["nat"].index(expected[0])
        for rule in live["nat"][:first]:
            source, wan = option(rule, "-s"), option(rule, "-o")
            try:
                overlaps = source is None or ipaddress.ip_address(node["remote"]) in ipaddress.ip_network(source, strict=False)
            except ValueError:
                overlaps = True
            if "!" in rule:
                overlaps = True
            if overlaps and (wan is None or wan == path["interface"] or wan.endswith("+") and path["interface"].startswith(wan[:-1]) or "!" in rule):
                drift.append("An earlier POSTROUTING rule may bypass the peer SNAT (including MASQUERADE).")
                break
    return {"drift": drift, "blockers": blockers}
