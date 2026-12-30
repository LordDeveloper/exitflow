"""Read-only peer diagnostics. Never infer a measured egress from a route lookup."""
import ipaddress
import json
import shlex
import sqlite3
from contextlib import closing


UNKNOWN = "Unverified"


def saved_nodes(root):
    """Do not use state.database: opening it can create/migrate persistent state."""
    path = root / "agent.sqlite3"
    if path.exists():
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT config FROM peers")]
    return [json.loads(path.read_text()) for path in (root / "exits").glob("*/node.json")]


def interfaces(run):
    return run("wg", "show", "interfaces").stdout.split()


def collect(run, root, interface, peer_ip):
    address = ipaddress.IPv4Address(peer_ip)
    peer_ip = str(address)
    if interface not in interfaces(run):
        raise ValueError("The selected WireGuard interface does not exist.")
    # Query only public fields: wg dump/showconf also expose secret keys.
    fields = {}
    for field in ("allowed-ips", "endpoints", "latest-handshakes", "transfer", "persistent-keepalive"):
        fields[field] = dict(line.split(None, 1) for line in
                             run("wg", "show", interface, field).stdout.splitlines() if line.strip())
    matches = []
    for key, allowed in fields["allowed-ips"].items():
        networks = [ipaddress.ip_network(cidr) for cidr in allowed.replace(",", " ").split() if cidr != "(none)"]
        if any(address in net for net in networks):
            matches.append((max(net.prefixlen for net in networks if address in net), key, allowed))
    if not matches:
        raise ValueError("No live peer owns this IP on the selected interface.")
    longest = max(row[0] for row in matches)
    owners = [row for row in matches if row[0] == longest]
    if len(owners) != 1:
        raise ValueError("Ambiguous live peer IP ownership.")
    _, key, allowed = owners[0]
    checks, errors = [], []

    def check(name, status, reason):
        checks.append(dict(name=name, status=status, reason=reason))

    def read(*args, json_data=False):
        try:
            result = run(*args, check=False, timeout=10)
            if result.returncode:
                raise ValueError("command failed")
            if not json_data:
                return result.stdout
            value = json.loads(result.stdout)
            if args[0] == "ip" and (not isinstance(value, list) or not all(isinstance(row, dict) for row in value)):
                raise ValueError("Invalid iproute2 JSON response")
            return value
        except (OSError, ValueError, RuntimeError):
            errors.append(" ".join(args) + ": unavailable")
            return None

    try:
        nodes = saved_nodes(root)
        if not all(isinstance(n, dict) for n in nodes):
            raise ValueError("Invalid saved peer metadata")
    except (OSError, ValueError, sqlite3.Error):
        nodes = []
        errors.append("ExitFlow saved metadata unavailable")
    candidates = [n for n in nodes if n.get("protocol") == "wireguard" and
                  n.get("remote") == peer_ip and
                  (n.get("parent_id") if n.get("kind") == "peer" else n.get("id")) == interface]
    node = candidates[0] if len(candidates) == 1 else {}
    expected = node.get("address", UNKNOWN)
    try:
        public_address = ipaddress.IPv4Address(expected).is_global
    except ipaddress.AddressValueError:
        public_address = False
    identity = (bool(node) and node.get("client_public_key") == key and public_address and
                type(node.get("table")) is int and 1 <= node["table"] <= 4294967295)
    check("Peer configuration", "PASS" if identity else "FAIL" if node else "UNVERIFIED",
          "Live key and saved peer identity match." if identity else
          "Saved key, public egress IPv4 or routing table is invalid." if node else "No unique ExitFlow metadata matches this peer.")
    rules = read("ip", "-j", "-4", "rule", "show", json_data=True)
    routes = read("ip", "-j", "-4", "route", "show", "table", "all", json_data=True)
    lookup = read("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", peer_ip,
                  "iif", interface, json_data=True)
    addresses = read("ip", "-j", "-4", "address", "show", json_data=True)
    nat = read("iptables-save", "-t", "nat")
    mangle = read("iptables-save", "-t", "mangle")
    filtering = read("iptables-save", "-t", "filter")
    nft = read("nft", "-j", "list", "ruleset", json_data=True)
    forwarding = read("sysctl", "-n", "net.ipv4.ip_forward")
    table = node.get("table")
    route = (lookup or [{}])[0]
    exact = [r for r in rules or [] if r.get("src") in (peer_ip, peer_ip + "/32") and
             str(r.get("table")) == str(table) and r.get("priority") == table]
    defaults = [r for r in routes or [] if str(r.get("table")) == str(table) and
                r.get("dst") == "default" and r.get("dev") == node.get("interface")]
    selectors = ("fwmark", "fwmask", "iif", "oif", "tos", "ipproto", "sport", "dport", "not")
    qualified = any(any(selector in r for selector in selectors) or
                    r.get("dst", "all") not in ("all", "0.0.0.0/0") for r in exact)
    predicted = bool(lookup) and route.get("dev") == node.get("interface") and str(route.get("table", "main")) == str(table)
    policy_status = ("UNVERIFIED" if rules is None or routes is None or lookup is None or not node else
                     "FAIL" if not exact or not defaults or not predicted else
                     "WARN" if qualified else "PASS")
    check("Policy routing", policy_status, "Expected source rule and table default " +
          ("found with matching FIB prediction; packet marks and earlier rules still require review." if policy_status == "PASS" else
           "not established; traffic may fall through to the main table (eth0)."))
    assigned = any(a.get("local") == expected for row in addresses or [] for a in row.get("addr_info", []))
    check("Public IP assigned", "UNVERIFIED" if addresses is None or not node else "PASS" if assigned else "FAIL",
          "Saved egress IP " + ("is assigned on the host." if assigned else "was not found on the host."))
    nat_lines = [shlex.split(line) for line in (nat or "").splitlines() if line.startswith("-A ")]
    def option(tokens, flag):
        return tokens[tokens.index(flag) + 1] if flag in tokens and tokens.index(flag) + 1 < len(tokens) else None
    snat = [t for t in nat_lines if t[:2] == ["-A", "POSTROUTING"] and
            option(t, "-s") in (peer_ip, peer_ip + "/32") and option(t, "-o") == node.get("interface") and
            option(t, "-j") == "SNAT" and option(t, "--to-source") == expected]
    check("NAT / SNAT", "UNVERIFIED" if nat is None or not node else "WARN" if snat else "FAIL",
          "Expected SNAT exists; earlier rules, jumps and conntrack can override it." if snat else
          "Expected per-peer SNAT missing or unavailable; a broad MASQUERADE may select eth0's primary IP.")
    conflicts = []
    if node:
        for rule in rules or []:
            if rule in exact or rule.get("table") in ("local", 255):
                continue
            try:
                source = rule.get("src", "all")
                overlap = source == "all" or address in ipaddress.ip_network(source, strict=False)
                earlier = int(rule.get("priority", 0)) <= int(table or 0)
            except (ValueError, TypeError):
                overlap, earlier = True, True
            if overlap and earlier:
                conflicts.append(rule)
    check("Routing conflicts", "UNVERIFIED" if rules is None or not node else "WARN" if conflicts else "PASS",
          "Earlier potentially overlapping rules found; review selectors and target tables." if conflicts else
          "No earlier source-overlapping rule found in the IPv4 snapshot; marks/nftables still require review.")
    check("IP forwarding", "UNVERIFIED" if forwarding is None else "PASS" if forwarding.strip() == "1" else "FAIL",
          "net.ipv4.ip_forward=" + (forwarding.strip() if forwarding else UNKNOWN))
    reason = ("No cooperating probe inside the selected live WireGuard peer is available. "
              "A namespace/veth changes the ingress interface; spoofing the active peer IP or changing its routes "
              "can interfere with live traffic. Host curl and FIB lookup cannot verify forwarding, marks or SNAT.")
    check("Internet access", "UNVERIFIED", reason)
    check("Egress IP match", "UNVERIFIED", reason)
    parent = next((n for n in nodes if n.get("id") == interface), node if node.get("kind") != "peer" else {})
    optimization = {k: parent.get(k, UNKNOWN) for k in ("mss_enabled", "mss_value", "block_quic")}
    mss_evidence = [line for line in (mangle or "").splitlines() if "TCPMSS" in line]
    quic_evidence = [line for line in (filtering or "").splitlines() if "--dport 443" in line and
                     ("REJECT" in line or "DROP" in line)]
    for name in ("MSS clamping", "QUIC blocking"):
        check(name, "UNVERIFIED", "Configured intent and live rule evidence are included; chain reachability requires traffic verification.")
    transfer = fields["transfer"].get(key, "").split()
    return dict(schema_version=1, wireguard_interface=interface, peer_ip=peer_ip, public_key=key,
                allowed_ips=allowed, endpoint=fields["endpoints"].get(key, UNKNOWN),
                latest_handshake=fields["latest-handshakes"].get(key, UNKNOWN),
                received_bytes=transfer[0] if len(transfer) == 2 else UNKNOWN,
                transmitted_bytes=transfer[1] if len(transfer) == 2 else UNKNOWN,
                persistent_keepalive=fields["persistent-keepalive"].get(key, UNKNOWN),
                expected_egress_public_ip=expected, actual_egress_public_ip=UNKNOWN,
                active_probe=dict(status="UNVERIFIED", classification="not_performed", reason=reason),
                outbound_interface=route.get("dev", UNKNOWN), routing_table=table or UNKNOWN,
                default_gateway=route.get("gateway", "Direct/on-link" if route.get("dev") else UNKNOWN), routing_rules=rules,
                predicted_routing_table=route.get("table", "main" if route.get("dev") else UNKNOWN),
                routing_tables=routes, potential_routing_conflicts=conflicts, forwarding_route_lookup=lookup,
                route_lookup_classification="FIB prediction only; not an active probe",
                packet_mark_connection_mark=dict(status="UNVERIFIED", mangle_rules=mangle, nft_ruleset=nft),
                snat_masquerade_rules=nat, ip_forwarding_status=forwarding,
                mss_clamping_status_and_value=dict(configured=optimization, status="UNVERIFIED",
                                                   observed_rules=mss_evidence), quic_blocking_status=dict(
                    configured=optimization["block_quic"], status="UNVERIFIED", observed_rules=quic_evidence,
                    live_filter_rules=filtering),
                checks=checks, collection_errors=errors)


def cli(run, root, interface=None, peer_ip=None, as_json=False):
    if as_json and (not interface or not peer_ip):
        raise ValueError("--json requires --interface and --peer-ip.")
    if not interface:
        available = interfaces(run)
        if not available:
            raise ValueError("No WireGuard interfaces found.")
        for index, name in enumerate(available, 1):
            print(f"{index}. {name}")
        choice = input("WireGuard Interface: ").strip()
        if not choice.isdecimal() or not 1 <= int(choice) <= len(available):
            raise ValueError("Invalid interface selection.")
        interface = available[int(choice) - 1]
    if not peer_ip:
        peer_ip = input("Peer IP: ").strip()
    result = collect(run, root, interface, peer_ip)
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        for name, value in result.items():
            if name != "checks":
                print(f"{name.replace('_', ' ').title()}: {json.dumps(value) if isinstance(value, (dict, list)) else value}")
        for row in result["checks"]:
            print(f"[{row['status']}] {row['name']}: {row['reason']}")
    return result
