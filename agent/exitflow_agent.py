"""Install and manage dedicated ExitFlow VPN exits on a Linux server."""

import argparse
import asyncio
import base64
import binascii
import fcntl
import hashlib
from contextlib import contextmanager
import ipaddress
import json
import os
import platform
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from agent import execution, host_addresses, http_service, peer_conntrack, peer_diagnostics, peer_egress, release_metadata, service_manager, state, tcp_optimization, terminal, wg_optimization
from src.agent_transport import parse_link
from src.desktop_update import LATEST, RELEASES, digest, read_url, version
import tempfile

ROOT = Path("/etc/exitflow")
LEGACY_ROOT = Path("/etc/exitflow-agent")
BINARY = Path("/usr/local/sbin/exitflow")
LEGACY_BINARY = BINARY.with_name("exitflow-agent")
SYSTEMD_DIR = Path("/etc/systemd/system")
UNIT = "exitflow-exit@"
ACCEL = Path("/opt/exitflow-accel-ppp")
ACCEL_COMMIT = "d80cdc61e82f7beb578f6c8232644f508ec95bb5"
SYSCTL = Path("/etc/sysctl.d/90-exitflow-agent.conf")
WIREGUARD_KEEPALIVE = 1
PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"


class AgentError(Exception):
    pass


class ExitNotFound(AgentError, http_service.InterfaceNotFound):
    pass


class ExitConflict(AgentError, http_service.InterfaceConflict):
    pass


def command(*args, data=None, check=True, live=False, timeout=90, low_priority=False):
    env = {**os.environ, "PATH": PATH, "LC_ALL": "C"}
    name = Path(args[0]).name
    if timeout == 90:
        timeout = 10 if name in {"ip", "ss", "wg", "systemd-notify"} else 60 if name == "systemctl" else 90
    if name == "apt-get":
        low_priority = True
        env.update(DEBIAN_FRONTEND="noninteractive", DEBIAN_PRIORITY="critical",
                   APT_LISTCHANGES_FRONTEND="none", NEEDRESTART_MODE="l")
        args = (args[0], "-o", "Acquire::Retries=1", "-o", "Acquire::http::Timeout=30",
                "-o", "Acquire::https::Timeout=30", "-o", "DPkg::Lock::Timeout=60",
                "-o", "Dpkg::Use-Pty=0", *args[1:])
    if getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
        if "LD_LIBRARY_PATH_ORIG" in env:
            env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")
    if low_priority and (adjustment := 10 - os.getpriority(os.PRIO_PROCESS, 0)) > 0:
        args = ("/usr/bin/nice", "-n", str(adjustment), *args)
    try:
        result = execution.run(args, data=data, live=live, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AgentError(f"{name} timed out after {timeout:g}s; its process group was stopped.") from None
    except TimeoutError:
        raise
    except OSError as exc:
        raise AgentError(f"Could not run {name}: {exc.strerror or 'operating system error'}.") from None
    if check and result.returncode:
        if name == "wg-quick":
            lines = [diagnostic_text(line) for line in (result.stderr or "").splitlines()
                     if line.strip() and not line.startswith("[#]")]
            if lines:
                raise AgentError(f"wg-quick failed (exit {result.returncode}): " + " | ".join(lines)[:1000])
        raise AgentError(f"{name} failed (exit {result.returncode}). Check service logs and existing host configuration.")
    return result


def diagnostic_text(value):
    value = re.sub(r"[A-Za-z0-9+/]{43}=", "[redacted key]", str(value))
    return "".join(char if char.isprintable() else " " for char in value).strip()


def require_root():
    if os.geteuid() != 0:
        raise AgentError("Run as root, for example sudo exitflow.")


def write(path, content, mode=0o600):
    execution.check()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def network(name):
    value = str(name)
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", value):
        raise AgentError("Invalid Linux interface name.")
    return value


def inventory():
    rows = json.loads(command("ip", "-j", "-4", "address", "show", "up").stdout)
    addresses = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("ifname")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
            continue
        if name == "lo" or re.fullmatch(r"ef[0-9a-f]{8}[0-9]*", name):
            continue
        info = row.get("addr_info")
        if not isinstance(info, list):
            continue
        for item in info:
            if isinstance(item, dict) and item.get("scope") == "global" and eligible_public_ipv4(item.get("local")):
                addresses.append({"interface": name, "address": item["local"]})
    return addresses


PRIVATE_EGRESS_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def eligible_public_ipv4(value):
    try:
        address = ipaddress.IPv4Address(str(value))
    except ValueError:
        return False
    # Keep documentation ranges usable in test and lab deployments while
    # excluding addresses that can never be public egress sources.
    return not (address.is_loopback or address.is_multicast or address.is_unspecified
                or address.is_link_local or any(address in network for network in PRIVATE_EGRESS_NETWORKS))


def ipv4(value):
    try:
        address = ipaddress.IPv4Address(str(value))
    except ValueError:
        raise AgentError("Enter a valid IPv4 address.") from None
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
        raise AgentError("Use a routable, non-loopback IPv4 address.")
    return str(address)


def public_ipv4(value):
    address = ipv4(value)
    if not eligible_public_ipv4(address):
        raise AgentError("Use an eligible public IPv4 address.")
    return address


def endpoint_address(value):
    value = str(value or "").strip()
    if not value or len(value) > 253 or any(char.isspace() for char in value):
        raise AgentError("Enter a valid WireGuard endpoint address.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", value):
            raise AgentError("Enter a valid WireGuard endpoint address.") from None
        return value


@contextmanager
def peer_database():
    try:
        with state.database(ROOT) as db:
            yield db
    except (TimeoutError, execution.OperationCancelled):
        raise
    except (state.DatabaseError, KeyError, ValueError, OSError):
        raise AgentError("Could not read or update agent.sqlite3. Check agent storage and legacy peer metadata.") from None


def nodes():
    with peer_database() as db:
        return [json.loads(row[0]) for row in db.execute_sql("SELECT config FROM peers ORDER BY id")]


def child_nodes(parent_id):
    with peer_database() as db:
        # Legacy v1 migrations may have left the indexed parent column empty.
        rows = db.execute_sql(
            """SELECT config, id FROM peers WHERE parent_id=?
               UNION ALL SELECT config, id FROM peers WHERE parent_id IS NULL AND kind='legacy'
               ORDER BY id""", (parent_id,))
        return [node for raw, _ in rows if (node := json.loads(raw)).get("parent_id") == parent_id]


def read_node(node_id):
    if not isinstance(node_id, str) or not state.NODE_ID.fullmatch(node_id):
        raise AgentError("Invalid exit ID.")
    with peer_database() as db:
        row = db.execute_sql("SELECT config FROM peers WHERE id=?", (node_id,)).fetchone()
        if row is None:
            raise ExitNotFound("Exit not found.")
        return json.loads(row[0])


def save_node(node):
    with peer_database() as db:
        state.save(db, node)


def optimization_settings(data, allowed=True, creating=False):
    try:
        return wg_optimization.settings(data, allowed=allowed, creating=creating)
    except ValueError as error:
        raise AgentError(str(error)) from None


def install_optimization_script():
    try:
        return wg_optimization.install(ROOT, write)
    except ValueError as error:
        raise AgentError(str(error)) from None


def optimization_arguments(node):
    settings = optimization_settings(node)
    return [str(settings["mss_value"]), str(settings["mss_enabled"]).lower(), str(settings["block_quic"]).lower()]


def optimization_hooks(node):
    path = shlex.quote(str(ROOT / "optimize.sh"))
    arguments = " ".join(optimization_arguments(node))
    return [f"PostUp = /bin/bash {path} up %i {arguments} --hook",
            f"PostDown = /bin/bash {path} down %i {arguments} --hook"]


def refresh_optimization_hooks(node):
    config = node_dir(node) / (node["id"] + ".conf")
    if not config.is_file():
        return False
    original = config.read_text(encoding="utf-8").splitlines()
    interface = next((index for index, line in enumerate(original) if line.strip() == "[Interface]"), None)
    if interface is None:
        return False
    path = re.escape(shlex.quote(str(ROOT / "optimize.sh")))
    hooks = re.compile(rf"^\s*Post(?:Up|Down)\s*=\s*(?:/bin/bash\s+)?{path}\s+(?:up|down)\s+%i(?:\s|$)")
    updated = [*original[:interface + 1], *optimization_hooks(node),
               *(line for line in original[interface + 1:] if not hooks.match(line))]
    if updated != original:
        write(config, "\n".join(updated) + "\n")
    return True


def optimization_error(node, action):
    return node_dir(node) / f"optimization-{action}.error"


def optimize_wireguard(node, add):
    if not wg_optimization.supported(node):
        return
    action = "up" if add else "down"
    command("/bin/bash", str(ROOT / "optimize.sh"), action, network(node["id"]),
            *optimization_arguments(node), timeout=25)
    optimization_error(node, action).unlink(missing_ok=True)


def delete_node(node_id):
    with peer_database() as db:
        db.execute_sql("DELETE FROM peers WHERE id=?", (node_id,))


def node_dir(node):
    return ROOT / "exits" / node["id"]


def service(node, *args, **kwargs):
    try:
        return command("systemctl", *args, UNIT + node["id"] + ".service", **kwargs)
    except AgentError as error:
        try:
            logs = service_manager.exit_journal(command, node["id"])
            detail = next((line for line in reversed(logs) if re.search(
                r"wg-quick failed|AgentError|Error:|permission denied|unable to|not found|already exists", line, re.I)), "")
        except AgentError:
            detail = ""
        record_node_error(node, detail or str(error))
        raise


def record_node_error(node, message):
    directory = node_dir(node)
    if not directory.is_dir():
        return
    try:
        write(directory / "last-error.json", json.dumps({"message": diagnostic_text(message)[:1200], "at": time.time()}) + "\n")
    except (AgentError, OSError):
        pass


def last_node_error(node):
    try:
        value = json.loads((node_dir(node) / "last-error.json").read_text())
        if isinstance(value, dict) and isinstance(value.get("message"), str) and isinstance(value.get("at"), (int, float)):
            return {"last_error": diagnostic_text(value["message"])[:1200], "last_error_at": value["at"]}
    except (OSError, ValueError):
        pass
    return {}


def accel_binary():
    version = ACCEL / ACCEL_COMMIT[:12]
    daemon = version / "sbin" / "accel-pppd"
    return daemon if daemon.is_file() and any(version.glob("lib*/accel-ppp/libsstp.so")) else None


def select_pool(current, client_address=None):
    routes = json.loads(command("ip", "-j", "-4", "route", "show", "table", "all").stdout)
    used = [ipaddress.ip_network(row["pool"]) for row in current if row.get("pool")]
    for route in routes:
        destination = route.get("dst", "default")
        try:
            prefix = ipaddress.IPv4Network(destination, strict=False)
        except ValueError:
            continue
        if prefix.prefixlen:
            used.append(prefix)
    if client_address is not None:
        pool = ipaddress.IPv4Network(f"{client_address.ip}/30", strict=False)
        if any(pool.overlaps(item) for item in used):
            raise ExitConflict("The tunnel address overlaps an existing exit or host route.")
        return pool
    for pool in ipaddress.IPv4Network("10.245.0.0/16").subnets(new_prefix=30):
        if not any(pool.overlaps(item) for item in used):
            return pool
    raise AgentError("No unused pool in 10.245.0.0/16.")


def select_interface_pool(current):
    routes = json.loads(command("ip", "-j", "-4", "route", "show", "table", "all").stdout)
    used = [ipaddress.ip_network(row["pool"]) for row in current if row.get("pool")]
    for route in routes:
        destination = route.get("dst", "default")
        try:
            prefix = ipaddress.IPv4Network(destination, strict=False)
        except ValueError:
            continue
        if prefix.prefixlen:
            used.append(prefix)
    for pool in ipaddress.IPv4Network("10.245.0.0/16").subnets(new_prefix=24):
        if not any(pool.overlaps(item) for item in used):
            return pool
    raise AgentError("No unused WireGuard tunnel subnet in 10.245.0.0/16.")


def exit_label(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 60 or not value.strip().isprintable():
        raise AgentError("Enter an exit name of 1–60 printable characters.")
    return value.strip()


def exit_port(value):
    raw = str(value)
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= 65535:
        raise AgentError("Invalid listen port.")
    return int(raw)


def blank(value):
    return value is None or isinstance(value, str) and not value.strip()


def provisioning_fields(data, proto):
    client_public_key = data.get("client_public_key")
    if client_public_key is not None and client_public_key != "":
        if proto != "wireguard":
            raise AgentError("client_public_key is only supported for WireGuard.")
        try:
            if not isinstance(client_public_key, str):
                raise ValueError
            decoded = base64.b64decode(client_public_key, validate=True)
            if (len(decoded) != 32 or not any(decoded)
                    or base64.b64encode(decoded).decode("ascii") != client_public_key):
                raise ValueError
        except (ValueError, binascii.Error):
            raise AgentError("client_public_key must be canonical base64 encoding of a nonzero 32-byte WireGuard public key.") from None
    mtu = data.get("mtu")
    if blank(mtu):
        mtu = 1420 if proto == "wireguard" else 1460
    if not re.fullmatch(r"[0-9]{3,4}", str(mtu)) or not 576 <= int(mtu) <= (9000 if proto == "wireguard" else 1500):
        raise AgentError("Invalid MTU (WireGuard: 576-9000; SSTP: 576-1500).")
    fields = {"mtu": int(mtu)}
    if client_public_key is not None and client_public_key != "":
        fields["client_public_key"] = client_public_key
    client_address = data.get("client_address")
    if not blank(client_address):
        try:
            if not isinstance(client_address, str) or "/" not in client_address:
                raise ValueError
            client = ipaddress.IPv4Interface(client_address)
            pool = ipaddress.IPv4Network(f"{client.ip}/30", strict=False)
            if client.network.prefixlen not in (30, 32) or client.ip not in pool.hosts():
                raise ValueError
            ipv4(client.ip)
        except ValueError:
            raise AgentError("Use a usable IPv4 tunnel host with a /30 or /32 prefix.") from None
        fields["client_address"] = str(client)
    if proto == "wireguard":
        dns = data.get("dns")
        dns = "1.1.1.1" if blank(dns) or dns == [] else dns
        if isinstance(dns, str):
            dns = [item.strip() for item in dns.split(",")]
        if not isinstance(dns, list) or not dns or not all(isinstance(item, str) for item in dns):
            raise AgentError("DNS must be an IPv4 address or a list of IPv4 addresses.")
        fields["dns"] = ", ".join(ipv4(item) for item in dns)
        if not blank(data.get("listen_port")):
            fields["listen_port"] = exit_port(data["listen_port"])
    else:
        for key, limit in (("username", 128), ("password", 256)):
            value = data.get(key)
            if not blank(value):
                if (not isinstance(value, str) or not 1 <= len(value) <= limit
                        or not re.fullmatch(r"[!-~]+", value) or any(char in value for char in "\"'\\#")
                        or key == "username" and value == "*"):
                    raise AgentError(f"Invalid SSTP {key}: use 1-{limit} ASCII characters without spaces, quotes, backslashes or #.")
                fields[key] = value
    return fields


def select_port(current, proto, address, endpoint, value):
    # WireGuard binds all host addresses; SSTP binds only the selected source IPv4.
    try:
        output = command("ss", "-H", "-l", "-n", "-u" if proto == "wireguard" else "-t").stdout
    except AgentError:
        raise AgentError("Could not inspect host listeners before allocating a port.") from None
    occupied = set()
    for line in output.splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        host, _, port = columns[3].rpartition(":")
        if port.isdecimal() and (proto == "wireguard" or host in (address, "*", "0.0.0.0", "[::]", "::")):
            occupied.add(int(port))
    occupied.update(item["port"] for item in current if item["protocol"] == proto and not is_sstp_group(item) and (
        proto == "wireguard" or item["address"] == address or item["endpoint"] == endpoint))
    if not blank(value):
        port = exit_port(value)
        if port in occupied:
            raise ExitConflict("The requested server port is already in use.")
        return port
    if proto == "sstp" and 443 not in occupied:
        return 443
    start = secrets.randbelow(16384)
    for offset in range(16384):
        port = 49152 + (start + offset) % 16384
        if port not in occupied:
            return port
    raise AgentError("No unused ephemeral server port is available.")


def check_exit_conflict(current, proto, address, endpoint, port, exclude=None):
    if any(item["id"] != exclude and item["protocol"] == proto and not is_sstp_group(item) and (
        (item["address"] == address or item["port"] == port) if proto == "wireguard" else
        item["port"] == port and (item["address"] == address or item["endpoint"] == endpoint)
    ) for item in current):
        raise ExitConflict("An exit already uses that IP or port for this protocol.")


def check_server_interface_conflict(current, address, port):
    if any(item.get("id") is not None and item.get("protocol") == "wireguard"
           and item.get("address") == address and item.get("port") == port for item in current):
        raise ExitConflict("A WireGuard server interface already uses that address and port.")


def provisioning_fingerprint(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def activate_node(node):
    if wg_optimization.supported(node):
        node["node_suspended"] = False
        save_node(node)
    service(node, "enable", "--now")
    node["activation_pending"] = False
    save_node(node)


def resume_node(node):
    if node["protocol"] == "sstp" and node.get("kind") == "peer":
        node = refresh_sstp_member(node)
    if node["protocol"] == "wireguard":
        directory = node_dir(node)
        changed = False
        if node.get("kind") == "interface":
            if not (directory / (node["id"] + ".conf")).is_file() or not node.get("public_key"):
                configure_wireguard_parent(node)
                changed = True
        elif node.get("kind") == "peer":
            refresh_peer_config(node, parent_for(node))
            changed = True
        elif not all((directory / name).is_file() for name in (node["id"] + ".conf", "client.conf")):
            configure_wireguard(node)
            changed = True
        if changed:
            save_node(node)
    activate_node(node)
    return node


def parent_for(node):
    parent_id = node.get("parent_id")
    if not parent_id:
        raise AgentError("This operation requires a server WireGuard interface.")
    parent = read_node(parent_id)
    if parent.get("kind") != "interface" or parent.get("protocol") != "wireguard":
        raise AgentError("The server WireGuard interface no longer exists.")
    return parent


def parent_peer_address(parent, requested, current):
    pool = ipaddress.IPv4Network(parent["pool"])
    if requested:
        try:
            interface = ipaddress.IPv4Interface(str(requested))
        except ValueError:
            raise AgentError("Enter a valid tunnel IPv4 address.") from None
        if interface.ip not in pool or interface.ip in (pool.network_address, pool.broadcast_address):
            raise ExitConflict("The tunnel address must belong to the server interface subnet.")
        address = str(interface.ip)
    else:
        used = {item.get("remote") for item in current}
        address = next((str(host) for host in pool.hosts()
                        if str(host) != parent["local"] and str(host) not in used), None)
        if not address:
            raise AgentError("No unused tunnel address remains on this server interface.")
    if any(item.get("remote") == address for item in current):
        raise ExitConflict("The tunnel address is already assigned to this server interface.")
    return address


def configure_wireguard_parent(node, excluded_peers=()):
    directory = node_dir(node)
    private = node.get("private_key")
    if not private:
        private = command("wg", "genkey").stdout.strip()
        node["private_key"] = private
        save_node(node)
    public_key = node.get("public_key")
    if not public_key:
        public_key = command("wg", "pubkey", data=private + "\n").stdout.strip()
        node["public_key"] = public_key
    lines = ["[Interface]", *optimization_hooks(node), f"Address = {node['local']}/{ipaddress.IPv4Network(node['pool']).prefixlen}",
             f"ListenPort = {node['port']}", f"MTU = {node.get('mtu', 1420)}", f"PrivateKey = {private}", "Table = off", ""]
    for peer in child_nodes(node["id"]):
        if peer.get("peer_suspended") or peer["id"] in excluded_peers:
            continue
        lines.extend(["[Peer]", f"PublicKey = {peer['client_public_key']}",
                      f"PresharedKey = {peer['preshared_key']}", f"AllowedIPs = {peer['remote']}/32",
                      f"PersistentKeepalive = {effective_wireguard_peer(peer, node)['keepalive']}", ""])
    write(directory / (node["id"] + ".conf"), "\n".join(lines))


def sync_wireguard_peer(parent, peer, remove=False):
    if service(parent, "is-active", check=False).returncode != 0:
        return
    args = ["wg", "set", parent["id"], "peer", peer["client_public_key"]]
    if remove:
        args.append("remove")
    else:
        args += ["preshared-key", "/dev/stdin", "allowed-ips", peer["remote"] + "/32",
                 "persistent-keepalive", str(effective_wireguard_peer(peer, parent)["keepalive"])]
    command(*args, data=(peer.get("preshared_key", "") + "\n") if not remove else None)


def peer_defaults(parent):
    return {"endpoint": parent["endpoint"], "endpoint_port": parent.get("endpoint_port") or parent["port"],
            "keepalive": parent.get("keepalive", WIREGUARD_KEEPALIVE)}


def remember_peer_overrides(parent, peer):
    if "peer_overrides" not in peer:
        peer["peer_overrides"] = [key for key, value in peer_defaults(parent).items()
                                  if peer.get(key, value) != value]


def refresh_peer_config(peer, parent):
    peer.update(effective_wireguard_peer(peer, parent))
    peer["peer_suspended"] = False
    save_node(peer)
    configure_wireguard_peer(peer)
    configure_wireguard_parent(parent)
    save_node(parent)


def stop_node(node):
    if wg_optimization.supported(node):
        node["node_suspended"] = True
        save_node(node)
    service(node, "disable", "--now")
    if node.get("kind") == "peer" and node["protocol"] == "wireguard":
        parent = parent_for(node)
        node["peer_suspended"] = True
        node["activation_pending"] = False
        save_node(node)
        sync_wireguard_peer(parent, node, remove=True)
        configure_wireguard_parent(parent)
        save_node(parent)


def persistent_keepalive(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 0 <= int(value) <= 65535:
        raise AgentError("Invalid persistent keepalive.")
    return int(value)


def create_server_interface(data):
    optimization = optimization_settings(data, creating=True)
    if not (ROOT / "installed").exists():
        raise AgentError("Run the installation wizard on the server first.")
    label = exit_label(data.get("label"))
    if data.get("protocol") != "wireguard":
        raise AgentError("Only WireGuard server interfaces support peer egresses.")
    fields = provisioning_fields(data, "wireguard")
    if fields.get("client_public_key"):
        raise AgentError("A server WireGuard interface cannot contain a client peer key.")
    request_id = data.get("request_id")
    if request_id is not None and (not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise AgentError("Invalid provisioning request ID.")
    current = nodes()
    previous = next((item for item in current if request_id and item.get("request_id") == request_id), None)
    if previous:
        if previous.get("kind") != "interface":
            raise ExitConflict("This provisioning request ID belongs to a peer.")
        if previous.get("activation_pending"):
            resume_node(previous)
        return public(previous)
    available = inventory()
    selected_address = data.get("address")
    if selected_address:
        selected_address = public_ipv4(selected_address)
    selected = next((row for row in available if (not selected_address or row["address"] == selected_address)
                     and (not data.get("interface") or row["interface"] == data.get("interface"))), None)
    if not selected:
        raise AgentError("Select an eligible public IPv4 address and host interface for the server interface.")
    endpoint = endpoint_address(data.get("endpoint") or selected["address"])
    port = select_port(current, "wireguard", selected["address"], endpoint, data.get("port"))
    endpoint_port = exit_port(data["endpoint_port"]) if "endpoint_port" in data else None
    keepalive = persistent_keepalive(data.get("keepalive", WIREGUARD_KEEPALIVE))
    check_server_interface_conflict(current, selected["address"], port)
    pool = select_interface_pool(current)
    node_id = "ef" + secrets.token_hex(4)
    while any(node["id"] == node_id for node in current):
        node_id = "ef" + secrets.token_hex(4)
    hosts = list(pool.hosts())
    node = {"id": node_id, "kind": "interface", "label": label, "protocol": "wireguard",
            "address": selected["address"], "interface": selected["interface"], "endpoint": endpoint,
            "port": port, "pool": str(pool), "local": str(hosts[0]), "mtu": fields["mtu"],
            "keepalive": keepalive, **({"endpoint_port": endpoint_port} if endpoint_port else {}),
            "activation_pending": True, **optimization}
    if request_id:
        node["request_id"] = request_id
    directory = node_dir(node)
    directory.mkdir(mode=0o700, parents=True)
    save_node(node)
    try:
        configure_wireguard_parent(node)
        save_node(node)
        activate_node(node)
    except (AgentError, OSError, ValueError):
        # Keep the identity and generated configuration for a same-request retry.
        save_node(node)
        raise
    return public(node)


def wireguard_peer_egress(address, host):
    route = json.loads(command("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", address).stdout)
    if not route or route[0].get("dev") != host["interface"]:
        raise AgentError("Configure provider source routing for this address and interface first.")
    return {"interface": host["interface"], "gateway": route[0].get("gateway", "")}


def wait_for_wireguard_egress(address):
    # network-online can precede secondary addresses and provider routes.
    deadline = time.monotonic() + 10
    while True:
        try:
            host = next((row for row in inventory() if row["address"] == address), None)
            if host is None:
                raise AgentError(f"The saved WireGuard peer IPv4 {address} is not assigned to the host.")
            return wireguard_peer_egress(address, host)
        except AgentError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(1, remaining))


def create_server_peer(data):
    optimization_settings(data, allowed=False)
    parent = parent_for({"parent_id": data.get("parent_id")})
    label = exit_label(data.get("label"))
    address = public_ipv4(data.get("address"))
    ensure_address = data.get("ensure_address", False)
    if type(ensure_address) is not bool:
        raise AgentError("ensure_address must be a boolean.")
    request_id = data.get("request_id")
    if request_id is not None and (not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise AgentError("Invalid provisioning request ID.")
    current = nodes()
    previous = next((item for item in current if request_id and item.get("request_id") == request_id), None)
    if previous:
        if (previous.get("parent_id") != parent["id"] or previous.get("address") != address
                or previous.get("dashboard_owner") != data.get("dashboard_owner")):
            raise ExitConflict("This provisioning request ID belongs to another peer.")
        if previous.get("activation_pending"):
            resume_node(previous)
        return public(previous)
    if any(item.get("kind") == "peer" and item.get("parent_id") == parent["id"] and item.get("address") == address
           and item.get("dashboard_owner") == data.get("dashboard_owner") for item in current):
        raise ExitConflict("That public IPv4 is already assigned to this server interface.")
    fields = provisioning_fields(data, "wireguard")
    remote = parent_peer_address(parent, data.get("client_address"),
                                 [item for item in current if item.get("parent_id") == parent["id"]])
    node_id = "ef" + secrets.token_hex(4)
    while any(node["id"] == node_id for node in current):
        node_id = "ef" + secrets.token_hex(4)
    table = 10000
    while any(item.get("table") == table for item in current):
        table += 1
    client_private = command("wg", "genkey").stdout.strip()
    client_public = data.get("client_public_key") or command("wg", "pubkey", data=client_private + "\n").stdout.strip()
    if data.get("client_public_key") and any(item.get("parent_id") == parent["id"] and item.get("client_public_key") == client_public
           for item in current):
        raise ExitConflict("That WireGuard public key is already assigned to a peer on this node.")
    preshared = command("wg", "genpsk").stdout.strip()
    endpoint = endpoint_address(data.get("endpoint") or parent["endpoint"])
    endpoint_port = exit_port(data.get("endpoint_port") or data.get("port") or parent.get("endpoint_port") or parent["port"])
    keepalive = persistent_keepalive(data.get("keepalive", parent.get("keepalive", WIREGUARD_KEEPALIVE)))
    allowed_mode = data.get("allowed_mode", "internet")
    if allowed_mode not in ("node", "internet"):
        raise AgentError("Choose node-only or internet routing.")
    if ensure_address:
        try:
            configure_host_address_service()
            host = host_addresses.ensure(ROOT, address, command, write)
        except (OSError, ValueError) as error:
            raise AgentError(str(error)) from None
    else:
        host = next((row for row in inventory() if row["address"] == address), None)
    if not host:
        raise AgentError("Assign the selected public IPv4 to the host before creating a peer.")
    if data.get("interface") and data["interface"] != host["interface"]:
        raise AgentError("The selected IPv4 is not assigned to the selected host interface.")
    egress = wireguard_peer_egress(address, host)
    node = {"id": node_id, "kind": "peer", "parent_id": parent["id"], "label": label, "protocol": "wireguard",
            "address": address, **egress, "endpoint": endpoint, "endpoint_port": endpoint_port,
            "port": parent["port"], "pool": parent["pool"], "local": parent["local"], "remote": remote,
            "keepalive": keepalive, "allowed_mode": allowed_mode,
            "peer_overrides": [field for field in ("endpoint", "endpoint_port", "keepalive")
                               if field in data or (field == "endpoint_port" and "port" in data)],
            "table": table, "client_public_key": client_public,
            "client_private_key": client_private, "preshared_key": preshared, "mtu": fields["mtu"],
            "activation_pending": True}
    if data.get("dashboard_owner"):
        node["dashboard_owner"] = data["dashboard_owner"]
    if request_id:
        node["request_id"] = request_id
    directory = node_dir(node)
    directory.mkdir(mode=0o700, parents=True)
    save_node(node)
    try:
        configure_wireguard_peer(node)
        configure_wireguard_parent(parent)
        save_node(parent)
        save_node(node)
        activate_node(node)
    except (AgentError, OSError, ValueError):
        save_node(node)
        raise
    return public(node)


def wireguard_client_config(node, parent):
    # Existing full-tunnel peers retain their original policy on restart or edit.
    allowed = node["local"] + "/32" if node.get("allowed_mode") == "node" else "0.0.0.0/0"
    endpoint = node["endpoint"]
    if ":" in endpoint:
        endpoint = f"[{endpoint}]"
    return f"""[Interface]
PrivateKey = {node['client_private_key']}
Address = {node['remote']}/32
DNS = {node.get('dns', '1.1.1.1')}
MTU = {node.get('mtu', 1420)}

[Peer]
PublicKey = {parent.get('public_key', '')}
PresharedKey = {node['preshared_key']}
Endpoint = {endpoint}:{node['endpoint_port']}
AllowedIPs = {allowed}
PersistentKeepalive = {node.get('keepalive', WIREGUARD_KEEPALIVE)}
"""


def effective_wireguard_peer(node, parent):
    peer = dict(node)
    remember_peer_overrides(parent, peer)
    peer.update({key: value for key, value in peer_defaults(parent).items() if key not in peer["peer_overrides"]})
    return peer


def configure_wireguard_peer(node):
    parent = parent_for(node)
    write(node_dir(node) / "client.conf", wireguard_client_config(node, parent))
    if not node.get("peer_suspended"):
        sync_wireguard_peer(parent, node)


def is_sstp_group(node):
    return node.get("kind") == "interface" and node.get("protocol") == "sstp"


def check_sstp_client_endpoint(current, endpoint, port, exclude=None):
    if any(item["id"] != exclude and item["protocol"] == "sstp" and not is_sstp_group(item)
           and item["endpoint"] == endpoint and item.get("endpoint_port", item["port"]) == port
           for item in current):
        raise ExitConflict("The advertised SSTP endpoint and port are already assigned to another peer.")


def create_sstp_group(data):
    optimization_settings(data, allowed=False)
    if not (ROOT / "installed").exists() or not accel_binary():
        raise AgentError("Install ExitFlow with SSTP support first.")
    request_id = data.get("request_id")
    if request_id is not None and (not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise AgentError("Invalid provisioning request ID.")
    profile = {"label": exit_label(data.get("label")), "endpoint": ipv4(data["endpoint"]) if data.get("endpoint") else "",
               "port": exit_port(data.get("port") or 443)}
    if not blank(data.get("endpoint_port")):
        profile["endpoint_port"] = exit_port(data["endpoint_port"])
    if not blank(data.get("keepalive")):
        profile["keepalive"] = sstp_keepalive(data["keepalive"])
    current = nodes()
    fingerprint = provisioning_fingerprint(profile)
    if request_id:
        previous = next((row for row in current if row.get("request_id") == request_id), None)
        if previous:
            if not is_sstp_group(previous) or previous.get("request_fingerprint") != fingerprint:
                raise ExitConflict("This provisioning request ID belongs to another node.")
            return public(previous)
    taken = {row["id"] for row in current}
    node_id = "ef" + secrets.token_hex(4)
    while node_id in taken:
        node_id = "ef" + secrets.token_hex(4)
    node = {**profile, "id": node_id, "kind": "interface", "protocol": "sstp", "address": "", "interface": "",
            "request_id": request_id, "request_fingerprint": fingerprint}
    save_node(node)
    return public(node)


def sstp_keepalive(value):
    number = persistent_keepalive(value)
    if not 5 <= number <= 3600:
        raise AgentError("SSTP keepalive must be between 5 and 3600 seconds.")
    return number


def create_sstp_member(data):
    optimization_settings(data, allowed=False)
    parent = read_node(data["parent_id"])
    if not is_sstp_group(parent):
        raise AgentError("Choose an SSTP node.")
    address = public_ipv4(data.get("address"))
    duplicate = next((row for row in child_nodes(parent["id"]) if row["address"] == address), None)
    if duplicate and (not data.get("request_id") or duplicate.get("request_id") != data["request_id"]):
        raise ExitConflict("That outbound IPv4 is already in use on this SSTP node.")
    values = {**data, "address": address, "endpoint": data.get("endpoint") or parent["endpoint"] or address,
              "port": data.get("port") or parent["port"], "keepalive": data.get("keepalive") or parent.get("keepalive", 60),
              "endpoint_port": data.get("endpoint_port") or parent.get("endpoint_port")}
    values["sstp_overrides"] = [key for key in ("endpoint", "endpoint_port", "keepalive") if not blank(data.get(key))]
    return create_node(values)


def create_node(data):
    optimization_settings(data, allowed=False)
    if not (ROOT / "installed").exists():
        raise AgentError("Run the installation wizard on the server first.")
    label = exit_label(data.get("label"))
    proto = data.get("protocol")
    if proto not in ("wireguard", "sstp"):
        raise AgentError("Use wireguard or sstp.")
    if proto == "sstp" and not accel_binary():
        raise AgentError("Run the wizard with SSTP support first.")
    address, egress = ipv4(data.get("address")), network(data.get("interface"))
    endpoint = ipv4(data.get("endpoint") or address)
    fields = provisioning_fields(data, proto)
    request_id = data.get("request_id")
    if request_id is not None and (not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise AgentError("Invalid provisioning request ID.")
    requested_port = None if blank(data.get("port")) else exit_port(data["port"])
    identity = {"label": label, "protocol": proto, "address": address, "interface": egress,
                "endpoint": endpoint, **fields, "port": requested_port}
    parent_id = data.get("parent_id") if proto == "sstp" else None
    if parent_id:
        identity.update(parent_id=parent_id, keepalive=sstp_keepalive(data.get("keepalive", 60)),
                        endpoint_port=exit_port(data["endpoint_port"]) if data.get("endpoint_port") else None)
    fingerprint = provisioning_fingerprint(identity)
    current = nodes()
    previous = next((item for item in current if request_id and item.get("request_id") == request_id), None)
    if previous:
        if "request_fingerprint" in previous:
            matches = previous["request_fingerprint"] == fingerprint
        else:
            # Legacy metadata cannot distinguish automatic allocation from explicit values.
            legacy = {**previous, **provisioning_fields(previous, previous["protocol"])}
            legacy.setdefault("client_address", previous.get("remote", "") + "/32")
            matches = (all(legacy.get(key) == value for key, value in identity.items()
                           if key not in {"username", "password"} and (key != "port" or requested_port is not None))
                       and previous.get("client_public_key") == fields.get("client_public_key")
                       and legacy.get("listen_port") == fields.get("listen_port"))
        if not matches:
            raise ExitConflict("This provisioning request ID belongs to another exit.")
        if previous.get("activation_pending"):
            resume_node(previous)
        return public(previous)
    if {"interface": egress, "address": address} not in inventory():
        raise AgentError("Assign the selected IPv4 to the host interface before registering it.")
    port = select_port(current, proto, address, endpoint, data.get("port"))
    check_exit_conflict(current, proto, address, endpoint, port)
    if proto == "sstp":
        check_sstp_client_endpoint(current, endpoint, identity.get("endpoint_port") or port)
    # Verify the host's route for this source address uses the interface that NAT will match.
    route = json.loads(command("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", address).stdout)
    if not route or route[0].get("dev") != egress:
        raise AgentError("Configure provider source routing for this address and interface first.")
    client = ipaddress.IPv4Interface(fields["client_address"]) if "client_address" in fields else None
    pool = select_pool(current, client)
    node_id = "ef" + secrets.token_hex(4)
    while any(node["id"] == node_id for node in current):
        node_id = "ef" + secrets.token_hex(4)
    local, remote = map(str, pool.hosts())
    if client is not None and str(client.ip) == local:
        local, remote = remote, local
    fields.setdefault("client_address", remote + "/32")
    table = 10000
    while any(item.get("table") == table for item in current):
        table += 1
    node = {"id": node_id, "label": label, "address": address, "interface": egress,
            "endpoint": endpoint, "protocol": proto, "port": port, "pool": str(pool),
            "local": local, "remote": remote, "gateway": route[0].get("gateway", ""),
            "table": table, **{key: value for key, value in fields.items() if key not in {"username", "password"}}}
    if proto == "wireguard":
        node["keepalive"] = persistent_keepalive(data.get("keepalive", WIREGUARD_KEEPALIVE))
    if parent_id:
        node.update(kind="peer", parent_id=parent_id, keepalive=identity["keepalive"],
                    sstp_overrides=data["sstp_overrides"],
                    endpoint_port=identity["endpoint_port"] or port)
    if request_id:
        node["request_id"] = request_id
        node["request_fingerprint"] = fingerprint
    node["activation_pending"] = True
    directory = node_dir(node)
    directory.mkdir(mode=0o700, parents=True)
    saved = False
    try:
        if proto == "wireguard":
            save_node(node)
            saved = True
            configure_wireguard(node)
        else:
            configure_sstp(node, {**data, **fields})
        save_node(node)
        saved = True
        activate_node(node)
    except (TimeoutError, execution.OperationCancelled):
        # The persisted pending node reserves allocations for recovery or removal.
        raise
    except (AgentError, OSError, ValueError):
        if saved and request_id:
            # Keep the same identity and credentials for an explicit request retry.
            raise
        if saved:
            result = service(node, "disable", "--now", check=False)
            if result.returncode:
                raise AgentError(f"Exit {node_id} could not be rolled back. Check its systemd unit.") from None
            delete_node(node_id)
        shutil.rmtree(directory)
        raise
    return public(node)


def configure_wireguard(node):
    directory = node_dir(node)
    server_key = node.get("private_key") or command("wg", "genkey").stdout.strip()
    client_key = "" if node.get("client_public_key") else (
        node.get("client_private_key") or command("wg", "genkey").stdout.strip())
    server_public = node.get("public_key") or command("wg", "pubkey", data=server_key + "\n").stdout.strip()
    client_public = node.get("client_public_key") or command("wg", "pubkey", data=client_key + "\n").stdout.strip()
    shared = node.get("preshared_key") or command("wg", "genpsk").stdout.strip()
    node.update(private_key=server_key, client_private_key=client_key, public_key=server_public, preshared_key=shared)
    if node.get("activation_pending"):
        save_node(node)
    client_listen = f"ListenPort = {node['listen_port']}\n" if node.get("listen_port") else ""
    client_private = f"PrivateKey = {client_key}\n" if client_key else ""
    write(directory / (node["id"] + ".conf"), f"""[Interface]
Address = {node['local']}/30
ListenPort = {node['port']}
MTU = {node.get('mtu', 1420)}
PrivateKey = {server_key}
Table = off

[Peer]
PublicKey = {client_public}
PresharedKey = {shared}
AllowedIPs = {node['remote']}/32
PersistentKeepalive = {node.get('keepalive', WIREGUARD_KEEPALIVE)}
""")
    write(directory / "client.conf", f"""[Interface]
{client_private}Address = {node.get('client_address', node['remote'] + '/32')}
DNS = {node.get('dns', '1.1.1.1')}
MTU = {node.get('mtu', 1420)}
{client_listen}
[Peer]
PublicKey = {server_public}
PresharedKey = {shared}
Endpoint = {node['endpoint']}:{node['port']}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = {node.get('keepalive', WIREGUARD_KEEPALIVE)}
""")


def configure_sstp(node, data):
    fields = provisioning_fields(data, "sstp")
    directory = node_dir(node)
    cert = str(data.get("cert", ""))
    key = str(data.get("key", ""))
    generated = not cert and not key
    if generated:
        cert, key = generate_tls(directory, node["endpoint"])
    if not Path(cert).is_absolute() or not Path(key).is_absolute():
        raise AgentError("Provide absolute paths to the certificate chain and unencrypted private key.")
    for path in (Path(cert), Path(key)):
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise AgentError("TLS inputs must be regular PEM files of at most 1 MiB.")
    validate_sstp_certificate(cert, key, node["endpoint"])
    if not generated:
        write(directory / "server.pem", Path(cert).read_text())
        write(directory / "server.key", Path(key).read_text())
    username = fields.get("username", node["id"])
    password = fields.get("password") or secrets.token_urlsafe(27)
    write(directory / "chap-secrets", f"{username} * {password} {node['remote']}\n")
    write(directory / "client.json", json.dumps({"endpoint": node["endpoint"], "port": node.get("endpoint_port", node["port"]),
                                                "keepalive": node.get("keepalive", 60), "user": username, "password": password,
                                                "mtu": node.get("mtu", fields["mtu"]),
                                                "client_address": node.get("client_address", node["remote"] + "/32")}) + "\n")
    write(directory / "sstp.conf", f"""[modules]
log_syslog
sstp
auth_mschap_v2
chap-secrets

[core]
thread-count=2

[common]
single-session=deny

[log]
syslog=exitflow-{node['id']},daemon
level=3

[client-ip-range]
disable

[ppp]
ipv4=require
ipv6=deny
mtu={node.get('mtu', fields['mtu'])}
mru={node.get('mtu', fields['mtu'])}
lcp-echo-interval=20
lcp-echo-timeout=60

[sstp]
bind={node['address']}
port={node['port']}
accept=ssl
ppp-mode=async
ssl-protocol=tls1.2,tls1.3
ssl-pemfile={directory / 'server.pem'}
ssl-keyfile={directory / 'server.key'}
ifname={node['id']}%d

[chap-secrets]
gw-ip-address={node['local']}
chap-secrets={directory / 'chap-secrets'}
""")


def validate_sstp_certificate(cert, key, endpoint):
    # Validate that the key matches and the leaf certificate identifies the public endpoint.
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key, password=lambda: "")
        ip_check = command("openssl", "x509", "-in", cert, "-noout", "-checkip", endpoint)
        command("openssl", "x509", "-in", cert, "-noout", "-checkend", "0")
        if " does match certificate" not in ip_check.stdout:
            raise AgentError("The TLS certificate must include the public IPv4 in its SAN.")
    except (OSError, ssl.SSLError):
        raise AgentError("Could not load the TLS certificate and matching private key.") from None


def generate_tls(directory, endpoint):
    ca = directory / "ca.pem"
    ca_key = directory / "ca.key"
    leaf = directory / "server.pem"
    key = directory / "server.key"
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        csr = Path(temp) / "server.csr"
        extensions = Path(temp) / "server.ext"
        write(extensions, f"subjectAltName=IP:{endpoint}\nextendedKeyUsage=serverAuth\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n")
        command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                "-subj", "/CN=ExitFlow " + directory.name + " CA", "-keyout", str(ca_key), "-out", str(ca),
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        try:
            command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + endpoint,
                    "-keyout", str(key), "-out", str(csr))
            command("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                    "-set_serial", "0x" + secrets.token_hex(16), "-days", "397", "-out", str(leaf),
                    "-extfile", str(extensions))
        finally:
            ca_key.unlink(missing_ok=True)
    return str(leaf), str(key)


def policy(node, add):
    # A per-peer source rule chooses the same upstream for forwarding and source NAT.
    table = str(node["table"])
    remote = node["remote"] + "/32"
    prio = table
    routes = ["ip", "-4", "route"]
    rules = ["ip", "-4", "rule"]
    default = ["default", *(["via", node["gateway"]] if node["gateway"] else []),
               "dev", node["interface"], "table", table, "proto", "242"]
    exact = ["priority", prio, "from", remote, "lookup", table, "protocol", "242"]
    if add:
        used = command(*routes, "show", "table", table, check=False).stdout.strip()
        occupied = command(*rules, "show", "priority", prio).stdout.strip()
        if used or occupied:
            # A lost policy-owned marker must not strand an otherwise owned peer
            # policy after restart. Reuse only an exact protocol-242 identity.
            compatible = node.get("kind") == "peer" and node.get("protocol") == "wireguard"
            if compatible:
                try:
                    route_rows = json.loads(command("ip", "-j", "-4", "route", "show", "table", table).stdout)
                    rule_rows = json.loads(command("ip", "-j", "-4", "rule", "show", "priority", prio).stdout)
                    compatible = (isinstance(route_rows, list) and isinstance(rule_rows, list) and
                        len(route_rows) <= 1 and len(rule_rows) <= 1 and
                        all(r.get("dst") == "default" and peer_egress.owned_protocol(r.get("protocol")) and
                            r.get("dev") == node["interface"] and r.get("gateway", "") == node["gateway"] and
                            not r.get("multipath") and r.get("type", "unicast") == "unicast" for r in route_rows) and
                        all(r.get("src") in (node["remote"], remote) and str(r.get("table")) == table and
                            r.get("priority") == node["table"] and peer_egress.owned_protocol(r.get("protocol")) and
                            r.get("dst", "all") in ("all", "0.0.0.0/0") and
                            not any(k in r for k in ("fwmark", "fwmask", "iif", "oif", "not", "tos", "ipproto", "sport", "dport"))
                            for r in rule_rows))
                    used, occupied = bool(route_rows), bool(rule_rows)
                except (ValueError, TypeError, AttributeError):
                    compatible = False
            if not compatible:
                raise AgentError("ExitFlow routing table or rule priority is already in use.")
        if not used:
            command(*routes, "add", *default)
        try:
            if not occupied:
                command(*rules, "add", *exact)
        except AgentError:
            if not used:
                command(*routes, "del", *default, check=False)
            raise
    else:
        command(*rules, "del", *exact, check=False)
        command(*routes, "del", *default, check=False)


def firewall(node, add):
    node_id = node["id"]
    if node.get("kind") == "interface":
        tag = ["-m", "comment", "--comment", "ExitFlow Agent " + node_id]
        rules = [("filter", "INPUT", ["-d", node["address"], "-p", "udp", "--dport", str(node["port"])] + tag + ["-j", "ACCEPT"])]
        failed = False
        for table, chain, fields in rules:
            args = ["iptables", "-w", "5", "-t", table]
            exists = command(*args, "-C", chain, *fields, check=False).returncode == 0
            if add and not exists:
                command(*args, "-I", chain, "1", *fields)
            if not add and exists:
                failed |= command(*args, "-D", chain, *fields, check=False).returncode != 0
        if failed:
            raise AgentError("Could not remove all ExitFlow firewall rules.")
        return
    # A trailing plus in an iptables interface matches the managed SSTP PPP prefix.
    wireguard_peer = node.get("kind") == "peer" and node["protocol"] == "wireguard"
    tunnel = (node.get("parent_id") if wireguard_peer else
              node_id if node["protocol"] == "wireguard" else node_id + "+")
    proto = "udp" if node["protocol"] == "wireguard" else "tcp"
    wan, remote, address = node["interface"], node["remote"] + "/32", node["address"]
    tag = ["-m", "comment", "--comment", "ExitFlow Agent " + node_id]
    rules = ([] if wireguard_peer else [
        ("filter", "INPUT", ["-d", address, "-p", proto, "--dport", str(node["port"])] + tag + ["-j", "ACCEPT"]),
        ("filter", "INPUT", ["-i", tunnel] + tag + ["-j", "DROP"]),
        ("filter", "FORWARD", ["-i", tunnel] + tag + ["-j", "DROP"]),
    ]) + [
        ("filter", "FORWARD", ["-i", tunnel, "-o", wan, "-s", remote] + tag + ["-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-i", wan, "-o", tunnel, "-d", remote, "-m", "conntrack",
                               "--ctstate", "ESTABLISHED,RELATED"] + tag + ["-j", "ACCEPT"]),
        ("nat", "POSTROUTING", ["-o", wan, "-s", remote] + tag + ["-j", "SNAT", "--to-source", address]),
    ]
    failed = False
    for table, chain, fields in rules:
        args = ["iptables", "-w", "5", "-t", table]
        exists = command(*args, "-C", chain, *fields, check=False).returncode == 0
        if add and not exists:
            command(*args, "-I", chain, "1", *fields)
        if not add and exists:
            failed |= command(*args, "-D", chain, *fields, check=False).returncode != 0
    if failed:
        raise AgentError("Could not remove all ExitFlow firewall rules.")
    if add and wireguard_peer:
        parent = parent_for(node)
        # A peer ACCEPT can precede the parent's filter jump. MSS lives in another table.
        if optimization_settings(parent)["block_quic"]:
            optimize_wireguard(parent, True)


def up(node):
    if is_sstp_group(node):
        raise AgentError("An SSTP node has no listener outside its peers.")
    directory = node_dir(node)
    (directory / "cleanup-complete").unlink(missing_ok=True)
    if node.get("kind") == "interface":
        uses_hooks = refresh_optimization_hooks(node)
        firewall(node, True)
        started = False
        try:
            command("wg-quick", "up", str(directory / (node["id"] + ".conf")))
            started = True
            command("ip", "link", "set", "dev", node["id"], "alias", "ExitFlow Agent " + node["id"])
            if not uses_hooks:
                optimize_wireguard(node, True)
        except AgentError:
            try:
                optimize_wireguard(node, False)
            finally:
                if started:
                    command("wg-quick", "down", str(directory / (node["id"] + ".conf")), check=False)
                firewall(node, False)
            raise
        command("systemd-notify", "--ready")
        return
    egress = None
    if node.get("kind") == "peer" and node["protocol"] == "wireguard":
        egress = wait_for_wireguard_egress(node["address"])
        node = {**node, **egress}
    policy(node, True)
    try:
        # ExecStopPost must remove the route actually installed by this invocation.
        write(directory / "policy-owned", json.dumps(egress) + "\n" if egress else "1\n")
    except OSError:
        policy(node, False)
        raise
    firewall(node, True)
    if node["protocol"] == "wireguard":
        if node.get("kind") != "peer":
            command("wg-quick", "up", str(directory / (node["id"] + ".conf")))
            try:
                command("ip", "link", "set", "dev", node["id"], "alias", "ExitFlow Agent " + node["id"])
            except AgentError:
                command("wg-quick", "down", str(directory / (node["id"] + ".conf")), check=False)
                raise
        command("systemd-notify", "--ready")
        return
    daemon = accel_binary()
    if not daemon:
        raise AgentError("ACCEL-PPP binary is missing.")
    env = dict(os.environ)
    env.pop("LD_LIBRARY_PATH", None)
    process = subprocess.Popen([str(daemon), "-c", str(directory / "sstp.conf")], env=env, start_new_session=True)
    try:
        deadline = time.monotonic() + 10
        endpoint = f"{node['address']}:{node['port']}"
        while time.monotonic() < deadline:
            execution.check()
            if process.poll() is not None:
                raise AgentError("The SSTP daemon exited during startup.")
            sockets = command("ss", "-Hlnpt", timeout=max(0.01, min(2, deadline - time.monotonic()))).stdout.splitlines()
            if any(endpoint in line.split() and f"pid={process.pid}," in line for line in sockets):
                command("systemd-notify", "--ready")
                result = process.wait()
                if not result:
                    raise AgentError("The SSTP daemon stopped unexpectedly.")
                return result
            time.sleep(max(0, min(.2, deadline - time.monotonic())))
        raise AgentError("The SSTP daemon did not open its configured listener.")
    except BaseException:
        execution.terminate(process)
        raise


def down(node):
    if is_sstp_group(node):
        return
    directory = node_dir(node)
    (directory / "cleanup-complete").unlink(missing_ok=True)
    marker = directory / "policy-owned"
    if marker.is_file() and node.get("kind") == "peer" and node["protocol"] == "wireguard":
        saved = marker.read_text().strip()
        if saved.startswith("{"):
            egress = json.loads(saved)
            node = {**node, "interface": egress["interface"], "gateway": egress["gateway"]}
    optimization_hook_ran = False
    try:
        if node["protocol"] == "wireguard" and node.get("kind") != "peer":
            result = command("ip", "-j", "link", "show", "dev", node["id"], check=False)
            links = json.loads(result.stdout) if result.returncode == 0 else []
            if any(row.get("ifalias") == "ExitFlow Agent " + node["id"] for row in links):
                config = directory / (node["id"] + ".conf")
                has_cleanup_hook = wg_optimization.supported(node) and refresh_optimization_hooks(node)
                command("wg-quick", "down", str(config))
                optimization_hook_ran = has_cleanup_hook and not optimization_error(node, "down").exists()
    finally:
        try:
            if not optimization_hook_ran:
                optimize_wireguard(node, False)
        finally:
            try:
                firewall(node, False)
            finally:
                if marker.exists():
                    policy(node, False)
    marker.unlink(missing_ok=True)
    if directory.is_dir():
        (directory / "cleanup-complete").touch(mode=0o600)


def remove_exit(node, *, service_stopped=False):
    if not service_stopped:
        service(node, "disable", "--now")
    directory = node_dir(node)
    # The unit's ExecStopPost does the same cleanup. Retry it here for
    # already-stopped legacy units or when cleanup did not complete.
    if not (directory / "cleanup-complete").is_file():
        down(node)
    else:
        optimize_wireguard(node, False)
    if directory.exists():
        shutil.rmtree(directory)
    delete_node(node["id"])


def public(node, statuses=None, sstp_available=None):
    out = {key: value for key, value in node.items()
           if key not in {"private_key", "client_private_key", "preshared_key", "dashboard_owner"}}
    if not str(out.get("label", "")).strip():
        out["label"] = "WireGuard node " + str(node.get("id", ""))[-4:]
    if is_sstp_group(node):
        available = bool(accel_binary()) if sstp_available is None else sstp_available
        out.update(active=available, enabled=available)
    else:
        if statuses is None:
            statuses = service_manager.exit_statuses(command, [node["id"]])
        status = statuses.get(node["id"], {})
        out.update(active=status.get("active", False), enabled=status.get("enabled", False))
    if node.get("client_public_key"):
        out["client_private_key_required"] = True
    if node.get("preshared_key"):
        out["preshared_key_configured"] = True
    if wg_optimization.supported(node):
        out["service_active"] = out["active"]
        link_up = wg_optimization.interface_up(node["id"])
        if link_up is not None:
            out["active"] = link_up
        out.update(optimization_settings(node), wg_optimization=True, optimization_profile=node.get("optimization_profile"))
        out["auto_recovery"] = bool(out["enabled"] and not node.get("node_suspended") and not node.get("activation_pending"))
        out.update(last_node_error(node))
        result = status.get("result")
        if not out.get("last_error") and result and result != "success":
            out["last_error"] = f"systemd: {result} (exit status {status.get('exit_status') or 'unknown'})"
    return out


def list_interfaces(owner=None, local_admin=False):
    addresses = inventory()
    current = nodes()
    statuses = service_manager.exit_statuses(command, [node["id"] for node in current if not is_sstp_group(node)])
    sstp = bool(accel_binary())
    parents = {node["id"]: node for node in current if node.get("kind") == "interface"}
    exits = [public(effective_wireguard_peer(node, parents[node["parent_id"]])
                    if node["protocol"] == "wireguard" and node.get("kind") == "peer" and node.get("parent_id") in parents
                    else node, statuses, sstp) for node in current]
    wireguard_parents = [row for row in exits if wg_optimization.supported(row)]
    if wireguard_parents:
        try:
            tcp = tcp_optimization.read()
        except (OSError, ValueError):
            tcp = {}
        for row in wireguard_parents:
            row.update(tcp)
    occupied_peers = {(node.get("parent_id"), node["address"]) for node in current if node.get("kind") == "peer" and
                      (node["protocol"] != "wireguard" or node.get("dashboard_owner") == owner)}
    if not local_admin:
        foreign_parents = {node["parent_id"] for node in current
                           if node.get("dashboard_owner") and node["dashboard_owner"] != owner}
        scopes = {node["id"]: node.get("dashboard_owner") for node in current}
        exits = [node for node in exits if scopes[node["id"]] in (None, owner)]
        for node in exits:
            if scopes[node["id"]]:
                node["dashboard_owned"] = True
            if node["id"] in foreign_parents:
                node["has_other_dashboard_peers"] = True
    occupied = {(node["protocol"], node["address"]): node["id"] for node in exits
                if node.get("kind", "legacy") == "legacy"}
    # Several Linux interfaces can report the same address; a peer occupies one IP slot per protocol.
    by_address = {}
    for address in addresses:
        by_address.setdefault(address["address"], []).append(address["interface"])
    slots = [{"protocol": proto, "address": address, "uplinks": uplinks,
              "peer_id": occupied.get((proto, address)), "available": proto == "wireguard" or sstp}
             for proto in ("wireguard", "sstp") for address, uplinks in by_address.items()]
    return {"interfaces": addresses, "exits": exits,
            "server_interfaces": [node for node in exits if node.get("kind") == "interface"],
            "peer_slots": [{"parent_id": node["id"], "address": address, "uplinks": uplinks,
                            "available": (node["protocol"] != "sstp" or sstp) and (node["id"], address) not in occupied_peers}
                           for node in exits if node.get("kind") == "interface"
                           for address in by_address for uplinks in [by_address[address]]],
            "slots": slots,
            "sstp": sstp, "host": socket.gethostname(),
            "create_options": ["wg_optimization", "optimization_profile", "tcp_optimization", "sstp_nodes", "server_interface", "parent_id", "endpoint_port", "keepalive", "allowed_mode", "port", "dns", "mtu", "client_address", "client_public_key", "listen_port", "username", "password", "request_id", "dashboard_owner", "bulk_remove", "custom_address"]}


def update_sstp_group(node, settings):
    if not settings or set(settings) - {"label", "endpoint", "endpoint_port", "keepalive"}:
        raise AgentError("Unsupported SSTP node settings.")
    updated = {**node}
    if "label" in settings:
        updated["label"] = exit_label(settings["label"])
    if "endpoint" in settings:
        updated["endpoint"] = ipv4(settings["endpoint"]) if settings["endpoint"] else ""
    if "endpoint_port" in settings:
        if settings["endpoint_port"] is None:
            updated.pop("endpoint_port", None)
        else:
            updated["endpoint_port"] = exit_port(settings["endpoint_port"])
    if "keepalive" in settings:
        updated["keepalive"] = sstp_keepalive(settings["keepalive"])
    save_node(updated)
    return public(updated)


def refresh_sstp_member(node):
    if "sstp_overrides" not in node:
        return node
    parent = read_node(node["parent_id"])
    defaults = {"endpoint": parent["endpoint"] or node["address"],
                "endpoint_port": parent.get("endpoint_port") or node["port"], "keepalive": parent.get("keepalive", 60)}
    changes = {key: value for key, value in defaults.items() if key not in node["sstp_overrides"] and node.get(key) != value}
    return update_sstp_member(node, changes, inherit=True) if changes else node


def update_sstp_member(node, settings, inherit=False):
    if not settings or set(settings) - {"label", "endpoint", "endpoint_port", "keepalive", "enabled", "inherit_defaults"}:
        raise AgentError("Unsupported SSTP peer settings.")
    if "enabled" in settings:
        if len(settings) != 1 or type(settings["enabled"]) is not bool:
            raise AgentError("Change enabled separately using a boolean value.")
        if settings["enabled"]:
            resume_node(node)
            node = read_node(node["id"])
        else:
            stop_node(node)
            node["activation_pending"] = False
            save_node(node)
        return public(node)
    updated = {**node}
    parent = read_node(node["parent_id"])
    if "label" in settings:
        updated["label"] = exit_label(settings["label"])
    if "endpoint" in settings:
        updated["endpoint"] = ipv4(settings["endpoint"] or parent["endpoint"] or node["address"])
    if "endpoint_port" in settings:
        updated["endpoint_port"] = exit_port(settings["endpoint_port"] or parent.get("endpoint_port") or node["port"])
    if "keepalive" in settings:
        updated["keepalive"] = sstp_keepalive(settings["keepalive"])
    if "inherit_defaults" in settings:
        if settings["inherit_defaults"] is not True or set(settings) - {"label", "inherit_defaults"}:
            raise AgentError("Inherit defaults separately from individual overrides.")
        updated["sstp_overrides"] = []
        save_node(updated)
        return public(updated)
    if not inherit and set(settings) - {"label"}:
        overrides = set(node.get("sstp_overrides", ("endpoint", "endpoint_port", "keepalive")))
        updated["sstp_overrides"] = sorted((overrides | (set(settings) - {"label"}))
                                           - {key for key, value in settings.items() if value is None})
    if updated == node:
        return public(node)
    check_sstp_client_endpoint(nodes(), updated["endpoint"], updated["endpoint_port"], node["id"])
    directory = node_dir(node)
    profile_path = directory / "client.json"
    profile = json.loads(profile_path.read_text())
    rotated = {}
    if updated["endpoint"] != node["endpoint"]:
        if not (directory / "ca.pem").is_file():
            validate_sstp_certificate(directory / "server.pem", directory / "server.key", updated["endpoint"])
        else:
            with tempfile.TemporaryDirectory(dir=directory) as staged:
                generate_tls(Path(staged), updated["endpoint"])
                rotated = {directory / name: (Path(staged) / name).read_text()
                           for name in ("server.pem", "server.key", "ca.pem")}
    if set(settings) != {"label"}:
        profile.update(endpoint=updated["endpoint"], port=updated["endpoint_port"], keepalive=updated["keepalive"])
        replacements = {profile_path: json.dumps(profile) + "\n", **rotated}
        originals = {path: path.read_text() for path in replacements}
        try:
            for path, content in replacements.items():
                write(path, content)
            save_node(updated)
        except (AgentError, OSError):
            for path, content in originals.items():
                write(path, content)
            raise
    else:
        save_node(updated)
    return updated if inherit else public(updated)


def update_node(node, settings):
    optimization_settings(settings, allowed=wg_optimization.supported(node))
    if is_sstp_group(node):
        return update_sstp_group(node, settings)
    if node["protocol"] == "sstp" and node.get("kind") == "peer":
        return update_sstp_member(node, settings)
    if node.get("kind") in {"interface", "peer"}:
        allowed = {"label", "endpoint", "endpoint_port", "keepalive", "enabled"}
        if wg_optimization.supported(node):
            allowed.update(wg_optimization.FIELDS | {wg_optimization.PROFILE_FIELD})
        if node.get("kind") == "peer":
            allowed.update({"inherit_defaults", "allowed_mode"})
        if not settings or set(settings) - allowed:
            raise AgentError("Unsupported node or peer settings.")
        if "enabled" in settings:
            if len(settings) != 1 or type(settings["enabled"]) is not bool:
                raise AgentError("Change enabled separately using a boolean value.")
            if settings["enabled"]:
                resume_node(node)
            else:
                stop_node(node)
                node["activation_pending"] = False
                save_node(node)
            return public(node)
        updated = {**node}
        if wg_optimization.FIELDS.intersection(settings):
            updated.update(optimization_settings({**node, **settings}))
        profile_field = wg_optimization.PROFILE_FIELD
        if profile_field in settings:
            profile = settings[profile_field]
            if (not isinstance(profile, str) or profile not in wg_optimization.PROFILES
                    or not wg_optimization.profile_matches(profile, optimization_settings(updated))):
                raise AgentError("The WireGuard optimization profile does not match the requested settings.")
            updated[profile_field] = profile
        elif wg_optimization.FIELDS.intersection(settings) and profile_field in updated:
            if not wg_optimization.profile_matches(updated[profile_field], optimization_settings(updated)):
                updated.pop(profile_field)
        inherited_fields = {key for key in ("endpoint", "endpoint_port") if key in settings and settings[key] is None
                            and node.get("kind") == "peer"}
        parent = parent_for(node) if node.get("kind") == "peer" and set(settings) & {"endpoint", "endpoint_port", "keepalive"} else None
        defaults = peer_defaults(parent) if parent else {}
        if "label" in settings:
            updated["label"] = exit_label(settings["label"])
        if "endpoint" in settings:
            updated["endpoint"] = defaults["endpoint"] if "endpoint" in inherited_fields else endpoint_address(settings["endpoint"])
        if "endpoint_port" in settings:
            value = settings["endpoint_port"]
            if "endpoint_port" in inherited_fields:
                updated["endpoint_port"] = defaults["endpoint_port"]
            elif value is None and node.get("kind") == "interface":
                updated.pop("endpoint_port", None)
            else:
                updated["endpoint_port"] = exit_port(value)
        if "keepalive" in settings:
            updated["keepalive"] = persistent_keepalive(settings["keepalive"])
        if "allowed_mode" in settings:
            if settings["allowed_mode"] not in ("node", "internet"):
                raise AgentError("Choose node-only or internet routing.")
            updated["allowed_mode"] = settings["allowed_mode"]
        if "inherit_defaults" in settings:
            if settings["inherit_defaults"] is not True or set(settings) - {"label", "inherit_defaults", "allowed_mode"}:
                raise AgentError("Inherit node defaults separately from endpoint and keepalive overrides.")
            updated["peer_overrides"] = []
            if updated.get("allowed_mode") != node.get("allowed_mode"):
                configure_wireguard_peer(updated)
            save_node(updated)
            return public(updated)
        if parent:
            previous = {**node}
            remember_peer_overrides(parent, previous)
            updated["peer_overrides"] = sorted((set(previous["peer_overrides"]) | (set(settings) & {"endpoint", "endpoint_port", "keepalive"}))
                                               - inherited_fields)
        if updated != node:
            optimization_changed = wg_optimization.supported(node) and optimization_settings(node) != optimization_settings(updated)
            profile_changed = profile_field in settings and node.get(profile_field) != updated.get(profile_field)
            active = wg_optimization.interface_up(node["id"]) if optimization_changed or profile_changed else None
            if optimization_changed or (profile_changed and active):
                if active is None:
                    active = service(node, "is-active", check=False).returncode == 0
                peer_originals = []
                try:
                    if peer_defaults(node) != peer_defaults(updated):
                        for peer in child_nodes(node["id"]):
                            if "peer_overrides" not in peer:
                                peer_originals.append(dict(peer))
                                remember_peer_overrides(node, peer)
                                save_node(peer)
                    optimize_wireguard(updated, active)
                    refresh_optimization_hooks(updated)
                    save_node(updated)
                except BaseException:
                    # Rollback must also work after request cancellation or a deadline.
                    token = execution.current.set(None)
                    try:
                        optimize_wireguard(node, active)
                        refresh_optimization_hooks(node)
                        save_node(node)
                        for peer in peer_originals:
                            save_node(peer)
                    except (AgentError, OSError):
                        raise AgentError("Could not restore previous WireGuard optimization settings; retry the update.") from None
                    finally:
                        execution.current.reset(token)
                    raise
                return public(updated)
            if node.get("kind") == "interface":
                if peer_defaults(node) != peer_defaults(updated):
                    for peer in child_nodes(node["id"]):
                        if "peer_overrides" not in peer:
                            remember_peer_overrides(node, peer)
                            save_node(peer)
            elif parent or updated.get("allowed_mode") != node.get("allowed_mode"):
                configure_wireguard_peer(updated)
            save_node(updated)
            if parent and "keepalive" in settings:
                # Persist the same interval applied by wg set, including an explicit 0.
                configure_wireguard_parent(parent)
        return public(updated)
    if not settings or set(settings) - {"label", "port", "endpoint", "enabled"}:
        raise AgentError("Only label, port, endpoint, and enabled can be updated.")
    if "enabled" in settings:
        if len(settings) != 1 or type(settings["enabled"]) is not bool:
            raise AgentError("Change enabled separately using a boolean value.")
        operation = "enable" if settings["enabled"] else "disable"
        if settings["enabled"]:
            resume_node(node)
        else:
            service(node, operation, "--now")
            if node.get("activation_pending"):
                node["activation_pending"] = False
                save_node(node)
        return public(node)

    updated = {**node}
    if "label" in settings:
        updated["label"] = exit_label(settings["label"])
    if "port" in settings:
        updated["port"] = exit_port(settings["port"])
    if "endpoint" in settings:
        updated["endpoint"] = ipv4(settings["endpoint"])
    directory = node_dir(node)
    if all(updated[key] == node[key] for key in ("port", "endpoint")):
        if updated != node:
            save_node(updated)
        return public(updated)

    current = nodes()
    check_exit_conflict(current, node["protocol"], node["address"], updated["endpoint"], updated["port"], node["id"])
    if updated["port"] != node["port"]:
        select_port([item for item in current if item["id"] != node["id"]], node["protocol"],
                    node["address"], updated["endpoint"], updated["port"])
    if node["protocol"] == "wireguard":
        server_path, client_path = directory / (node["id"] + ".conf"), directory / "client.conf"
        server_config = re.sub(r"(?m)^ListenPort = [0-9]+$", f"ListenPort = {updated['port']}", server_path.read_text())
        client_config = re.sub(r"(?m)^Endpoint = .+$", f"Endpoint = {updated['endpoint']}:{updated['port']}", client_path.read_text())
    else:
        if updated["endpoint"] != node["endpoint"]:
            validate_sstp_certificate(directory / "server.pem", directory / "server.key", updated["endpoint"])
        server_path, client_path = directory / "sstp.conf", directory / "client.json"
        server_config = re.sub(r"(?m)^port=[0-9]+$", f"port={updated['port']}", server_path.read_text())
        profile = json.loads(client_path.read_text())
        profile.update(endpoint=updated["endpoint"], port=updated["port"])
        client_config = json.dumps(profile) + "\n"

    originals = {path: path.read_text() for path in (server_path, client_path)}
    active = service(node, "is-active", check=False).returncode == 0
    if active:
        service(node, "stop")
    try:
        write(server_path, server_config)
        write(client_path, client_config)
        save_node(updated)
        if active:
            service(updated, "start")
    except (TimeoutError, execution.OperationCancelled):
        raise
    except (OSError, AgentError):
        try:
            for path, content in originals.items():
                write(path, content)
            save_node(node)
            if active:
                service(node, "start")
        except (OSError, AgentError):
            raise AgentError("Could not restore the previous exit configuration. Check its systemd unit.") from None
        raise AgentError("The update failed. The previous exit configuration was restored.") from None
    return public(updated)


def operate(payload, *, local_admin=False):
    if not isinstance(payload, dict):
        raise AgentError("Expected a JSON object.")
    action = payload.get("action")
    owner = payload.get("dashboard_owner")
    if owner is not None and (not isinstance(owner, str) or not re.fullmatch(r"[a-f0-9]{32}", owner)):
        raise AgentError("Invalid dashboard owner.")
    if action == "list":
        return list_interfaces(owner, local_admin)
    if action == "bulk-remove":
        ids = payload.get("ids")
        if not owner or not isinstance(ids, list) or not 1 <= len(ids) <= 256 or any(not isinstance(value, str) for value in ids):
            raise AgentError("Invalid dashboard peer batch.")
        # Validate the entire batch before making any change. Never delete parents
        # or peers owned by another dashboard through this endpoint.
        existing = []
        for node_id in dict.fromkeys(ids):
            try:
                node = read_node(node_id)
            except ExitNotFound:
                continue
            existing.append(node)
            if node.get("kind") != "peer" or node.get("dashboard_owner") != owner:
                raise ExitConflict("Batch contains a peer outside this dashboard.")
        parents = {}
        for node in existing:
            if node.get("protocol") == "wireguard":
                parent = parent_for(node)
                parents[parent["id"]] = parent
        # Write each parent once, before deleting metadata, so interruption
        # cannot leave removed peers in the configuration used on reboot.
        for parent in parents.values():
            configure_wireguard_parent(parent, excluded_peers=set(ids))
            save_node(parent)
        if existing:
            execution.report(f"Stopping {len(existing)} peer services")
            # Bound concurrent ExecStopPost workers on small servers.
            for offset in range(0, len(existing), 8):
                command("systemctl", "disable", "--now", *(UNIT + node["id"] + ".service" for node in existing[offset:offset + 8]))
        for index, node in enumerate(existing):
            execution.report(f"Removing peer {index + 1}/{len(existing)}")
            if node.get("protocol") == "wireguard":
                sync_wireguard_peer(parents[node["parent_id"]], node, remove=True)
            remove_exit(node, service_stopped=True)
        return {"removed_ids": list(dict.fromkeys(ids))}
    if action == "create":
        if payload.get("server_interface"):
            return create_sstp_group(payload) if payload.get("protocol") == "sstp" else create_server_interface(payload)
        if payload.get("parent_id"):
            return create_sstp_member(payload) if payload.get("protocol") == "sstp" else create_server_peer(payload)
        return create_node(payload)
    if action not in ("get", "update", "start", "stop", "restart", "remove", "export"):
        raise AgentError("Unsupported action.")
    node = read_node(payload.get("id"))
    if not local_admin and node.get("dashboard_owner") and node["dashboard_owner"] != owner:
        raise ExitConflict("This WireGuard peer belongs to another dashboard.")
    if action == "get":
        return {**public(node), **({"dashboard_owned": True} if owner and node.get("dashboard_owner") == owner else {})}
    if action == "update":
        settings = {key: value for key, value in payload.items() if key not in {"action", "id", "dashboard_owner"}}
        if tcp_optimization.FIELDS.intersection(settings):
            if not wg_optimization.supported(node) or set(settings) - tcp_optimization.FIELDS:
                raise AgentError("Change host TCP settings separately on a WireGuard node.")
            status = public(node)
            try:
                status.update(tcp_optimization.apply(settings, command, write))
            except (OSError, ValueError) as error:
                raise AgentError(str(error)) from None
            return status
        return update_node(node, settings)
    if is_sstp_group(node):
        if action != "remove":
            raise AgentError("Manage connections on each SSTP peer.")
        if child_nodes(node["id"]):
            raise ExitConflict("Remove the SSTP peers before deleting their node.")
        delete_node(node["id"])
        return {"removed": node["id"]}
    if action == "export":
        if node["protocol"] == "wireguard" and node.get("kind") == "peer":
            parent = parent_for(node)
            return {"protocol": "wireguard", "config": wireguard_client_config(effective_wireguard_peer(node, parent), parent),
                    "id": node["id"], "parent_id": node["parent_id"],
                    **({"client_public_key": node["client_public_key"], "client_private_key_required": True}
                       if node.get("client_public_key") else {})}
        path = node_dir(node) / ("client.conf" if node["protocol"] == "wireguard" and node.get("kind") != "interface" else
                                  node["id"] + ".conf" if node.get("kind") == "interface" else "client.json")
        ca = node_dir(node) / "ca.pem"
        ca_pem = ca.read_text() if ca.is_file() else ""
        return {"protocol": node["protocol"], "config": path.read_text(), "id": node["id"],
                **({"parent_id": node["parent_id"]} if node.get("parent_id") else {}),
                **({"client_public_key": node["client_public_key"], "client_private_key_required": True}
                   if node.get("client_public_key") else {}),
                **({"ca": ca_pem, "ca_sha256": hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca_pem)).hexdigest()}
                   if ca_pem else {})}
    if action == "start":
        node = resume_node(node)
    elif action == "stop":
        stop_node(node)
    elif action == "restart":
        if wg_optimization.supported(node):
            node["node_suspended"] = False
            save_node(node)
        if service(node, "is-active", check=False).returncode != 0:
            if node.get("kind") != "peer" and not wg_optimization.supported(node):
                raise AgentError("Start the node before restarting.")
            return public(resume_node(node))
        if node.get("kind") == "peer" and node["protocol"] == "wireguard":
            parent = parent_for(node)
            sync_wireguard_peer(parent, node, remove=True)
            refresh_peer_config(node, parent)
        if node["protocol"] == "sstp" and node.get("kind") == "peer":
            node = refresh_sstp_member(node)
        service(node, "restart")
    else:
        children = child_nodes(node["id"]) if node.get("kind") == "interface" else []
        if not local_admin and any(child.get("dashboard_owner") not in (None, owner) for child in children):
            raise ExitConflict("This node has WireGuard peers owned by another dashboard.")
        if children and payload.get("confirm_dependents") is not True:
            raise ExitConflict("This server interface has peers. Confirm dependent peer cleanup before removing it.")
        for child in children:
            sync_wireguard_peer(node, child, remove=True)
            remove_exit(child)
        parent = parent_for(node) if node.get("kind") == "peer" and node["protocol"] == "wireguard" else None
        if parent:
            sync_wireguard_peer(parent, node, remove=True)
        remove_exit(node)
        if parent:
            configure_wireguard_parent(parent)
            save_node(parent)
        return {"removed": node["id"]}
    if node.get("activation_pending"):
        node["activation_pending"] = False
        save_node(node)
    return public(node)


def setup_accel():
    if accel_binary():
        return
    with tempfile.TemporaryDirectory(prefix="exitflow-accel-") as work:
        source = str(Path(work) / "src")
        build = str(Path(work) / "build")
        prefix = ACCEL / ACCEL_COMMIT[:12]
        command("git", "init", "-q", source)
        command("git", "-C", source, "fetch", "--depth", "1",
                "https://github.com/accel-ppp/accel-ppp.git", ACCEL_COMMIT, live=True, timeout=300)
        command("git", "-C", source, "checkout", "--detach", "FETCH_HEAD")
        if command("git", "-C", source, "rev-parse", "HEAD").stdout.strip() != ACCEL_COMMIT:
            raise AgentError("Unexpected ACCEL-PPP source revision.")
        command("cmake", "-S", source, "-B", build, "-DCMAKE_INSTALL_PREFIX=" + str(prefix),
                "-DCMAKE_INSTALL_SYSCONFDIR=" + str(prefix / "etc"), "-DBUILD_TESTING=OFF",
                "-DRADIUS=OFF", "-DCMAKE_BUILD_TYPE=Release", live=True, timeout=180, low_priority=True)
        command("cmake", "--build", build, "--parallel", "1", live=True, timeout=1800, low_priority=True)
        command("cmake", "--install", build, live=True, timeout=120, low_priority=True)
        if not accel_binary():
            raise AgentError("ACCEL-PPP did not install its daemon.")


def public_host():
    configured = os.environ.get("EXITFLOW_PUBLIC_HOST")
    if configured:
        return configured
    try:
        with urlopen("https://api.ipify.org/", timeout=5) as response:
            return ipv4(response.read(64).decode().strip())
    except (AgentError, OSError, ValueError):
        addresses = inventory()
        if addresses:
            return addresses[0]["address"]
        raise AgentError("Set EXITFLOW_PUBLIC_HOST to the public address for the dashboard link.") from None


def load_config():
    values = {}
    try:
        for line in (ROOT / ".env").read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, value = map(str.strip, line.split("=", 1))
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            if not key.startswith("EXITFLOW_") or key[9:] in values:
                raise ValueError
            values[key[9:]] = value.strip()
        for key in ("PUBLIC_HOST", "BIND", "PORT", "USER", "PASSWORD", "PSK"):
            if not values[key]:
                raise ValueError
        ipaddress.IPv4Address(values["BIND"])
        parse_link(make_link(values))
    except (ValueError, KeyError, OSError):
        raise AgentError("Check the agent settings in /etc/exitflow/.env.") from None
    return values


def make_link(values, pin=""):
    query = {"psk": values["PSK"]}
    if pin:
        query["pin"] = pin
    user = quote(values["USER"], safe="")
    password = quote(values["PASSWORD"], safe="")
    return f"exitflow://{user}:{password}@{values['PUBLIC_HOST']}:{values['PORT']}?" + urlencode(query, quote_via=quote)


def print_link():
    values = load_config()
    certificate = ssl.PEM_cert_to_DER_cert((ROOT / "https.pem").read_text())
    print(make_link(values, hashlib.sha256(certificate).hexdigest()), flush=True)


def migrate_configuration():
    if not LEGACY_ROOT.exists() or LEGACY_ROOT.is_symlink():
        return
    if ROOT.exists():
        raise AgentError("Both /etc/exitflow and /etc/exitflow-agent exist. Resolve the old configuration directory first.")
    LEGACY_ROOT.rename(ROOT)
    # Earlier SSTP files reference certificate and secret paths in the old directory.
    LEGACY_ROOT.symlink_to(ROOT, target_is_directory=True)


def random_management_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0", 0))
        return str(listener.getsockname()[1])


def configure_host_address_service():
    # Remote upgrades preserve management units, so install this lazily too.
    path = SYSTEMD_DIR / host_addresses.UNIT
    content = host_addresses.unit(BINARY)
    if not path.is_file() or path.read_text() != content:
        write(path, content, 0o644)
        command("systemctl", "daemon-reload")
    command("systemctl", "enable", host_addresses.UNIT)


def configure_http():
    env = ROOT / ".env"
    if not env.exists():
        config = {"PUBLIC_HOST": public_host(), "BIND": "0.0.0.0",
                  "PORT": os.environ.get("EXITFLOW_PORT") or random_management_port(), "USER": "ef-" + secrets.token_hex(6),
                  "PASSWORD": secrets.token_urlsafe(27), "PSK": secrets.token_urlsafe(32)}
        parse_link(make_link(config))
        write(env, "# Apply changes with sudo exitflow restart.\n" +
              "".join(f"EXITFLOW_{key}={value}\n" for key, value in config.items()))
    config = load_config()
    certificate, key = ROOT / "https.pem", ROOT / "https.key"
    if certificate.exists() != key.exists():
        raise AgentError("The HTTPS certificate or private key is missing. Restore the original TLS identity before reinstalling.")
    if not certificate.exists():
        command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                "-subj", "/CN=ExitFlow Agent", "-keyout", str(key), "-out", str(certificate))
    write(SYSTEMD_DIR / host_addresses.UNIT, host_addresses.unit(BINARY), 0o644)
    write(SYSTEMD_DIR / "exitflow-agent.service", f"""[Unit]
Description=ExitFlow asynchronous HTTPS management agent
Wants=network-online.target {host_addresses.UNIT}
After=network-online.target {host_addresses.UNIT}

[Service]
Type=notify
NotifyAccess=all
UMask=0077
ExecStart={BINARY} serve
ExecStopPost={BINARY} http-down
Restart=on-failure
TimeoutStartSec=30

[Install]
WantedBy=multi-user.target
""", 0o644)
    return config


def configure_exit_units():
    install_optimization_script()
    template = SYSTEMD_DIR / "exitflow-exit@.service"
    write(template, f"""[Unit]
Description=ExitFlow VPN exit %i
Wants=network-online.target
Requisite=exitflow-agent.service
PartOf=exitflow-agent.service
After=network-online.target exitflow-agent.service
StartLimitIntervalSec=0

[Service]
Type=notify
RemainAfterExit=yes
NotifyAccess=all
UMask=0077
ExecStart={BINARY} up %i
ExecStopPost={BINARY} down %i
Restart=on-failure
RestartSec=10
TimeoutStartSec=45
TimeoutStopSec=30

[Install]
WantedBy=exitflow-agent.service
""", 0o644)
    # Older releases enabled exits directly under multi-user.target. Copy only
    # their enabled links so an Agent start also starts those same instances.
    previous = SYSTEMD_DIR / "multi-user.target.wants"
    wanted = SYSTEMD_DIR / "exitflow-agent.service.wants"
    for link in previous.glob("exitflow-exit@*.service"):
        node_id = link.name.removeprefix(UNIT).removesuffix(".service")
        if not state.NODE_ID.fullmatch(node_id) or not link.is_symlink() or link.resolve() != template.resolve():
            continue
        wanted.mkdir(exist_ok=True)
        target = wanted / link.name
        if not target.is_symlink():
            target.symlink_to(template)


def management_firewall(port, add):
    rule = ["-p", "tcp", "--dport", str(port), "-m", "comment", "--comment",
            "ExitFlow Agent HTTPS", "-j", "ACCEPT"]
    prefix = ["iptables", "-w", "5"]
    exists = command(*prefix, "-C", "INPUT", *rule, check=False).returncode == 0
    if add and not exists:
        command(*prefix, "-I", "INPUT", "1", *rule)
    elif not add and exists:
        command(*prefix, "-D", "INPUT", *rule)


_node_recovery_attempts = {}


def reconcile_wireguard_egress(addresses=None):
    if addresses is None:
        addresses = inventory()
    hosts = {row["address"]: row for row in addresses}
    current_nodes = nodes()
    parents = [node for node in current_nodes if wg_optimization.supported(node)]
    parent_statuses = service_manager.exit_statuses(command, [node["id"] for node in parents]) if parents else {}
    unavailable_parents = set()
    for parent in parents:
        status = parent_statuses.get(parent["id"], {})
        if parent.get("node_suspended") or status.get("enabled") is False:
            unavailable_parents.add(parent["id"])
        if status.get("transitioning"):
            unavailable_parents.add(parent["id"])
            continue
        link_up = wg_optimization.interface_up(parent["id"])
        if link_up is None and not status:
            continue
        attempt_started = time.time()
        try:
            if status and (link_up is False or (link_up is None and not status.get("active"))):
                unavailable_parents.add(parent["id"])
                key = (str(ROOT), parent["id"])
                now = time.monotonic()
                if (status.get("enabled") and not parent.get("node_suspended") and not parent.get("activation_pending")
                        and now - _node_recovery_attempts.get(key, float('-inf')) >= 30):
                    # Re-read intent immediately before recovery: a user may
                    # have stopped or deleted the node since inventory was read.
                    fresh = read_node(parent["id"])
                    if not fresh.get("node_suspended") and not fresh.get("activation_pending"):
                        _node_recovery_attempts[key] = now
                        reason = "WireGuard interface is missing or down." if link_up is False else "Node service stopped unexpectedly."
                        service(fresh, "restart")
                        if not last_node_error(parent) or status.get("result", "success") in {"", "success"}:
                            record_node_error(parent, reason + (" systemd: " + status["result"] if status.get("result") else ""))
                        unavailable_parents.discard(parent["id"])
                        link_up = True
        except (AgentError, OSError, ValueError) as error:
            if last_node_error(parent).get("last_error_at", 0) < attempt_started:
                record_node_error(parent, str(error))
            print(f"WireGuard node recovery failed for {parent['id']}: {error}", file=sys.stderr, flush=True)
            continue
        try:
            active = bool(status.get("active")) if link_up is None else link_up
            optimize_wireguard(parent, active and not parent.get("node_suspended", False))
        except (AgentError, OSError, ValueError) as error:
            record_node_error(parent, str(error))
            print(f"WireGuard optimization reconciliation failed for {parent['id']}: {error}", file=sys.stderr, flush=True)
    peers = [node for node in current_nodes if node["protocol"] == "wireguard" and node.get("kind") == "peer"
             and node.get("parent_id") not in unavailable_parents
             and not node.get("peer_suspended") and not node.get("activation_pending")
             and node["address"] in hosts]
    statuses = service_manager.exit_statuses(command, [peer["id"] for peer in peers])
    paths = {}
    live_egress = None
    for peer in peers:
        status = statuses.get(peer["id"], {})
        if not status.get("enabled") or status.get("transitioning"):
            continue
        try:
            address = peer["address"]
            if address not in paths:
                paths[address] = wireguard_peer_egress(address, hosts[address])
            current = paths[address]
            marker = node_dir(peer) / "policy-owned"
            saved = marker.read_text().strip() if marker.is_file() else ""
            installed = json.loads(saved) if saved.startswith("{") else {
                key: peer[key] for key in ("interface", "gateway")
            }
            changed = not status.get("active") or not saved or installed != current
            if peer.get("remote") and peer.get("table"):
                if any(n.get("id") != peer["id"] and n.get("table") == peer["table"] for n in current_nodes):
                    raise AgentError("Routing table is shared with another managed node; refusing automatic repair.")
                if live_egress is None:
                    live_egress = peer_egress.snapshot(command)
                health = peer_egress.assess(live_egress, peer, current)
                if health["blockers"]:
                    raise AgentError(" ".join(health["blockers"]))
                changed |= bool(health["drift"])
            if changed:
                # Rebuild missing rules/NAT even if the cached gateway has not changed.
                # Only this peer's routing unit restarts; its parent and keys stay intact.
                service(peer, "restart")
        except (AgentError, OSError, ValueError) as error:
            print(f"WireGuard egress reconciliation failed for {peer['id']}: {error}", file=sys.stderr, flush=True)


def wireguard_network_event(line):
    # A peer's own routes must not trigger another recovery pass.
    return bool(line) and not re.search(rb"\bproto 242\b|\bdev ef[0-9a-f]{8}\b", line)


async def watch_wireguard_network():
    env = {**os.environ, "PATH": PATH, "LC_ALL": "C"}
    if getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
        if "LD_LIBRARY_PATH_ORIG" in env:
            env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    while True:
        monitor = None
        try:
            monitor = await asyncio.create_subprocess_exec("ip", "-4", "monitor", "address", "route",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=env)
            await asyncio.to_thread(reconcile_wireguard_egress)
            while True:
                try:
                    line = await asyncio.wait_for(monitor.stdout.readline(), timeout=30)
                except TimeoutError:
                    # Firewall edits do not emit ip monitor events.
                    await asyncio.to_thread(reconcile_wireguard_egress)
                    continue
                if not line:
                    break
                if not wireguard_network_event(line):
                    continue
                # Coalesce address and route updates from the same network change.
                try:
                    async with asyncio.timeout(1):
                        while await monitor.stdout.readline():
                            pass
                except TimeoutError:
                    pass
                await asyncio.to_thread(reconcile_wireguard_egress)
        except (AgentError, OSError, ValueError) as error:
            print(f"WireGuard network monitor: {error}", file=sys.stderr, flush=True)
        finally:
            if monitor is not None and monitor.returncode is None:
                try:
                    monitor.terminate()
                except ProcessLookupError:
                    pass
                await monitor.communicate()
        await asyncio.sleep(5)


def serve_http():
    install_optimization_script()
    config = load_config()
    config["_STATE_ROOT"] = str(ROOT)
    with peer_database():
        pass

    def ready():
        port = int(config["PORT"])
        write(ROOT / "https-port", str(port))
        management_firewall(port, True)
        command("systemd-notify", "--ready")

    update = start_agent_update if BINARY.is_file() and Path(sys.executable).resolve() == BINARY else None
    asyncio.run(http_service.run(config, ROOT / "https.pem", ROOT / "https.key", operate, AgentError, ready,
                                 version=agent_version(), start_update=update, monitor=watch_wireguard_network))


def stop_http():
    marker = ROOT / "https-port"
    if marker.is_file():
        management_firewall(int(marker.read_text()), False)
        marker.unlink()


def restart_http():
    load_config()
    command("systemctl", "restart", "exitflow-agent.service")
    print_link()


def maintenance(action):
    uninstall = action == "uninstall"
    print("Remove ALL ExitFlow exits and their client credentials. Existing VPN connections will disconnect.")
    if uninstall:
        print("Also remove ExitFlow management settings, enrollment credentials, services and installed binaries.")
        print("Shared packages and the current IPv4 forwarding setting will be preserved.")
    else:
        print("Keep the installed agent, management settings and enrollment link.")
    if input(f"Type {action.upper()} to confirm: ").strip() != action.upper():
        print("Cancelled.")
        return False
    cleanup_installation(uninstall)
    print("ExitFlow uninstalled." if uninstall else "ExitFlow exits reset. The management link is unchanged.")
    return True


def cleanup_installation(uninstall=False):
    # Migrate old SSTP paths before stopping units; keep the compatibility alias until all peers stop.
    if ROOT.is_symlink():
        raise AgentError("Refusing cleanup through a symlinked ExitFlow configuration directory.")
    if LEGACY_ROOT.is_symlink() and LEGACY_ROOT.resolve() != ROOT.resolve():
        raise AgentError("The legacy ExitFlow configuration link points elsewhere. Resolve it before cleanup.")
    if uninstall and ACCEL.is_symlink():
        raise AgentError("Refusing cleanup through a symlinked ACCEL-PPP installation directory.")
    migrate_configuration()
    if (ROOT / "exits").is_symlink():
        raise AgentError("Refusing cleanup through a symlinked exits directory.")
    units = []
    binaries = set()
    for name, operation in (("exitflow-agent.service", "serve"), ("exitflow-exit@.service", "up %i"),
                            (host_addresses.UNIT, "host-addresses-up")):
        path = SYSTEMD_DIR / name
        if path.is_symlink():
            raise AgentError(f"Refusing to remove a symlinked service: {name}.")
        if path.exists():
            starts = [line for line in path.read_text().splitlines() if line.startswith("ExecStart=")]
            owned = [binary for binary in (BINARY, LEGACY_BINARY) if starts == [f"ExecStart={binary} {operation}"]]
            if not owned:
                raise AgentError(f"Service {name} is not owned by the ExitFlow installer.")
            units.append(path)
            binaries.update(owned)
    if uninstall and (SYSTEMD_DIR / "exitflow-agent.service") in units:
        command("systemctl", "disable", "--now", "exitflow-agent.service")
    if uninstall and (SYSTEMD_DIR / host_addresses.UNIT) in units:
        command("systemctl", "disable", "--now", host_addresses.UNIT)
    current = nodes()
    if current and (SYSTEMD_DIR / "exitflow-exit@.service") not in units:
        raise AgentError("The ExitFlow exit service template is missing. Restore it before cleanup.")
    for node in current:
        if not isinstance(node.get("id"), str) or not state.NODE_ID.fullmatch(node["id"]):
            raise AgentError("Invalid stored exit ID. Resolve peer metadata before cleanup.")
        if node_dir(node).is_symlink():
            raise AgentError("Refusing to remove a symlinked exit directory.")
    known = {node["id"] for node in current}
    if any(path.name not in known for path in (ROOT / "exits").glob("*") if state.NODE_ID.fullmatch(path.name)):
        raise AgentError("An exit directory has no peer metadata. Restore its metadata before cleanup.")
    for node in sorted(current, key=is_sstp_group):
        # Reuse the individual removal path, including ownership-scoped network cleanup.
        # Keep metadata and installation files if stopping or cleanup fails, allowing a retry.
        operate({"action": "remove", "id": node["id"]}, local_admin=True)
    if not uninstall:
        return
    stop_http()
    for unit in units:
        unit.unlink()
    command("systemctl", "daemon-reload")
    if SYSCTL.is_file() and not SYSCTL.is_symlink() and SYSCTL.read_text() == "net.ipv4.ip_forward = 1\n":
        SYSCTL.unlink()
    # Only the revision installed by setup_accel belongs to this installer.
    accel = ACCEL / ACCEL_COMMIT[:12]
    if accel.is_symlink():
        accel.unlink()
    elif accel.exists():
        shutil.rmtree(accel)
    if LEGACY_ROOT.is_symlink():
        LEGACY_ROOT.unlink()
    for binary in binaries:
        binary.unlink(missing_ok=True)
    shutil.rmtree(ROOT)


def wizard(wireguard_only=False):
    if not getattr(sys, "frozen", False):
        raise AgentError("Build the standalone agent binary before installing.")
    if not Path("/run/systemd/system").is_dir():
        raise AgentError("Installation requires a systemd host.")
    if not Path("/usr/bin/apt-get").exists():
        raise AgentError("This installer supports Debian and Ubuntu hosts.")
    install_agent(wireguard_only)


def missing_packages(packages):
    result = command("dpkg-query", "-W", "-f=${binary:Package}\t${db:Status-Status}\n",
                     *packages, check=False, timeout=30)
    if result.returncode not in (0, 1):
        raise AgentError("Could not inspect installed system packages.")
    installed = {name.partition(":")[0] for line in (result.stdout or "").splitlines()
                 for name, separator, status in [line.partition("\t")] if separator and status == "installed"}
    return [package for package in packages if package not in installed]


def install_agent(wireguard_only):
    print("ExitFlow server installation", flush=True)
    print("Install WireGuard tools, iproute2 and iptables, enable IPv4 forwarding and register systemd exit units.")
    if not wireguard_only:
        print("Build pinned ACCEL-PPP for SSTP. Existing services keep their own configuration.")
    packages = ["wireguard-tools", "iproute2", "iptables", "conntrack", "ca-certificates", "kmod", "openssl"]
    build_accel = not wireguard_only and not accel_binary()
    if not wireguard_only:
        packages += ["ppp"]
    if build_accel:
        packages += ["git", "cmake", "build-essential", "libssl-dev", "libpcre2-dev"]
    print("Preparing configuration...", flush=True)
    migrate_configuration()
    unit_files = (SYSTEMD_DIR / "exitflow-agent.service", SYSTEMD_DIR / "exitflow-exit@.service")
    old_starts = [line for unit in unit_files if unit.is_file() for line in unit.read_text().splitlines()
                  if line.startswith("ExecStart=")]
    old_binary = any(line.startswith(f"ExecStart={LEGACY_BINARY} ") for line in old_starts)
    if BINARY.exists() and Path(sys.executable).resolve() != BINARY and not any(
        line.startswith(f"ExecStart={BINARY} ") for line in old_starts
    ):
        raise AgentError(f"{BINARY} already exists and is not owned by the ExitFlow server installer.")
    missing = missing_packages(packages)
    if missing:
        print("Updating package lists and installing missing packages: " + ", ".join(missing), flush=True)
        command("apt-get", "update", live=True, timeout=600)
        command("apt-get", "install", "-y", "-o", "Dpkg::Options::=--force-confold", *missing, live=True, timeout=1200)
    else:
        print("Required packages are already installed; skipping APT.", flush=True)
    if build_accel:
        print("Preparing pinned ACCEL-PPP for SSTP...", flush=True)
        setup_accel()
    print("Configuring kernel modules and installing the agent binary...", flush=True)
    command("modprobe", "wireguard")
    if not wireguard_only:
        command("modprobe", "ppp_generic")
        command("modprobe", "ppp_async")
        if not Path("/dev/ppp").exists():
            raise AgentError("The host must provide /dev/ppp for ACCEL-PPP.")
    if Path(sys.executable).resolve() != BINARY:
        temporary = BINARY.with_name(".exitflow-" + secrets.token_hex(6))
        try:
            shutil.copyfile(sys.executable, temporary)
            temporary.chmod(0o755)
            os.replace(temporary, BINARY)
        finally:
            temporary.unlink(missing_ok=True)
    write(SYSCTL, "net.ipv4.ip_forward = 1\n", 0o644)
    configure_exit_units()
    command("sysctl", "-p", str(SYSCTL))
    print("Configuring HTTPS management and systemd units...", flush=True)
    configure_http()
    command("systemctl", "daemon-reload")
    write(ROOT / "installed", "1\n")
    command("systemctl", "enable", "exitflow-agent.service")
    print("Starting ExitFlow Agent service...", flush=True)
    command("systemctl", "restart", "exitflow-agent.service")
    if old_binary:
        LEGACY_BINARY.unlink(missing_ok=True)
    print("ExitFlow Agent installation complete.", flush=True)
    print_link()


def agent_version():
    try:
        return Path(__file__).with_name("agent-version.txt").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return "0.0.0"


def start_agent_update():
    # The transient unit must survive the management service restart.
    command("systemd-run", "--unit=exitflow-agent-update", "--collect", "--no-block",
            "--property=UMask=0077", "--property=Nice=10", str(BINARY), "update", timeout=5)


def download_agent_asset(url, staged, checksum, release_asset):
    limit = 64 * 1024 * 1024
    request = Request(url, headers={"User-Agent": "Exitflow"})
    sha256 = hashlib.sha256()
    size = 0
    deadline = time.monotonic() + 180
    with urlopen(request, timeout=15) as response, staged.open("wb") as target:
        while chunk := response.read1(256 * 1024):
            size += len(chunk)
            if size > limit or time.monotonic() >= deadline:
                raise ValueError("Invalid Agent download size or duration.")
            sha256.update(chunk)
            target.write(chunk)
        target.flush()
        os.fsync(target.fileno())
    if sha256.hexdigest() != checksum or (release_asset and (
            release_asset.get("size") != size or release_asset.get("digest") not in {None, "sha256:" + checksum})):
        raise ValueError("Agent download does not match the release.")


@contextmanager
def agent_update_directory():
    with BINARY.with_name(".exitflow-update.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AgentError("An ExitFlow Agent update is already running.") from None
        with tempfile.TemporaryDirectory(prefix=".exitflow-update-", dir=BINARY.parent) as temp:
            yield Path(temp)


def update_binary():
    if not BINARY.is_file() or Path(sys.executable).resolve() != BINARY:
        raise AgentError("Run the installed ExitFlow command to update it.")
    try:
        release = json.loads(read_url(LATEST, 1024 * 1024))
        tag = release["tag_name"]
        candidate_version = version(tag)
        if tag != "v" + ".".join(map(str, candidate_version)):
            raise ValueError
        component_version = release_metadata.agent_release_version(release, platform.machine(), read_url)
        candidate_version = version(component_version)
        if candidate_version <= version(agent_version()):
            print(f"ExitFlow {agent_version()} is up to date.")
            return False
    except (ValueError, KeyError, TypeError, OSError):
        raise AgentError("Could not check the latest ExitFlow release on GitHub.") from None

    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
    if not arch:
        raise AgentError("No ExitFlow release is available for this architecture.")
    asset = f"exitflow-agent-linux-{arch}"
    base = f"{RELEASES}/{tag}"
    print(f"Downloading ExitFlow {tag}…", flush=True)
    with agent_update_directory() as work:
        staged = work / "exitflow"
        try:
            entries = read_url(f"{base}/exitflow-agent-SHA256SUMS", 4096).decode("ascii").splitlines()
            matches = [match[1] for line in entries if
                       (match := re.fullmatch(rf"([a-f0-9]{{64}})  {re.escape(asset)}", line))]
            if len(matches) != 1:
                raise ValueError
            metadata = next((entry for entry in release.get("assets", []) if entry.get("name") == asset), None)
            download_agent_asset(f"{base}/{asset}", staged, matches[0], metadata)
        except (ValueError, OSError):
            raise AgentError("Could not download and verify the ExitFlow update.") from None
        staged.chmod(0o755)
        if command("env", "PYINSTALLER_RESET_ENVIRONMENT=1", str(staged), "--version",
                   timeout=60, low_priority=True).stdout.strip() != component_version:
            raise AgentError("The downloaded binary does not match the agent component version.")
        return activate_agent_update(staged, component_version)


def upgrade_installed_agent():
    if not BINARY.is_file() or not (SYSTEMD_DIR / service_manager.AGENT_UNIT).is_file():
        raise AgentError("An installed ExitFlow Agent is required. Run the installer for a new server.")
    candidate = Path(sys.executable).resolve()
    if candidate == BINARY or not getattr(sys, "frozen", False):
        raise AgentError("Run the verified release installer with --upgrade.")
    with agent_update_directory() as work:
        staged = work / "exitflow"
        shutil.copyfile(candidate, staged)
        staged.chmod(0o755)
        with staged.open("rb") as handle:
            os.fsync(handle.fileno())
        return activate_agent_update(staged, agent_version())


def activate_agent_update(staged, component_version):
    candidate_version = version(component_version)
    installed = command("env", "PYINSTALLER_RESET_ENVIRONMENT=1", str(BINARY), "--version",
                        timeout=60, low_priority=True).stdout.strip()
    try:
        installed_version = version(installed)
    except ValueError:
        raise AgentError("The installed binary did not report a valid version.") from None
    if candidate_version <= installed_version:
        print(f"ExitFlow {installed} is up to date.")
        return False
    backup = staged.with_name("previous")
    template = SYSTEMD_DIR / "exitflow-exit@.service"
    old_template = template.read_text() if template.is_file() else None
    print("Installing verified agent update...", flush=True)
    installed_candidate = staged.stat()
    os.link(BINARY, backup)
    os.replace(staged, BINARY)
    try:
        if old_template is not None:
            configure_exit_units()
            command("systemctl", "daemon-reload")
        print("Restarting ExitFlow management service...", flush=True)
        service_manager.restart(command)
    except (AgentError, OSError, KeyboardInterrupt) as error:
        print(f"Agent update activation failed: {error or type(error).__name__}", file=sys.stderr, flush=True)
        try:
            status = service_manager.status(command)
            if status:
                print(status, file=sys.stderr, flush=True)
        except AgentError:
            pass
        if not BINARY.is_file() or not os.path.samestat(BINARY.stat(), installed_candidate):
            raise AgentError("The installed binary changed during activation. Retry with the current installation.") from None
        os.replace(backup, BINARY)
        try:
            if old_template is not None and template.read_text() != old_template:
                write(template, old_template, 0o644)
                command("systemctl", "daemon-reload")
            service_manager.restart(command)
        except (AgentError, OSError):
            raise AgentError("The previous binary was restored. The management service could not restart.") from None
        raise AgentError("The update could not start. The previous binary and management service were restored.") from None
    print(f"ExitFlow v{component_version} installed.", flush=True)
    return True


def service_menu(info):
    selected = "1"
    while True:
        interactive = terminal.interactive() and os.environ.get("TERM", "dumb") != "dumb"
        if interactive:
            running = command("systemctl", "is-active", "exitflow-agent.service", check=False).returncode == 0
            choice = terminal.choose(info, agent_version(), "Running" if running else "Stopped", selected,
                                     menu=terminal.STATUS_MENU, title="Status / ExitFlow agent service")
            if choice is None:
                interactive = False
        if not interactive:
            choice = submenu("Status / Agent service", terminal.STATUS_MENU)
        if choice in {"q", "0"}:
            return
        action = {"1": "restart", "2": "stop", "3": "status", "4": "start"}.get(choice)
        if action is None:
            continue
        selected = choice
        try:
            if action == "status":
                print("\nExitFlow HTTP server logs (live). Press Ctrl+C to return to Status.", flush=True)
                try:
                    command("journalctl", "--unit=exitflow-agent.service", "--grep=^HTTP ",
                            "--lines=100", "--follow", "--no-pager", "--output=short-iso", live=True, timeout=None)
                except KeyboardInterrupt:
                    continue
            else:
                command("systemctl", action, "exitflow-agent.service")
                print("ExitFlow agent service " + {"restart": "restarted.", "stop": "stopped.", "start": "started."}[action])
        except AgentError as exc:
            print(exc, file=sys.stderr)
        if interactive:
            input("\nPress Enter to return to Status...")


def menu_operation(action, **fields):
    return operate({"action": action, **fields}, local_admin=True)


def submenu(title, entries, prompt="> ", details=()):
    if terminal.interactive() and os.environ.get("TERM", "dumb") != "dumb":
        choice = terminal.choose({}, agent_version(), selected=entries[0][0], menu=tuple(entries),
                                 title=title, details=details)
        if choice is not None:
            return choice
    print("\n" + "\n".join(terminal.BANNER))
    print("ExitFlow / " + title)
    for label, value, _style in details:
        print(f"{label}: {value}")
    for key, label, _hint, _style in entries:
        print(f"[{key}] {label}")
    return input(prompt).strip().lower() or "q"


def menu_choice(items, label):
    choices = [(str(index), description, "", "normal") for index, (_, description) in enumerate(items, 1)]
    choice = submenu(label, choices + [("q", "Back", "Return to the previous menu", "normal")],
                     f"{label} number [Enter to go back]: ")
    if choice == "q":
        return None
    if not re.fullmatch(r"[0-9]{1,9}", choice) or not 1 <= int(choice) <= len(items):
        raise AgentError(f"Select a valid {label.lower()} number.")
    return items[int(choice) - 1][0]


def show_exit_status(node):
    node_id = node["id"]
    fields = {}
    logs = []
    error = ""
    if not is_sstp_group(node):
        try:
            fields = service_manager.exit_diagnostics(command, node_id)
            logs = [diagnostic_text(line) for line in service_manager.exit_journal(command, node_id)
                    if line.strip() and not line.startswith("[#]")]
        except AgentError as exc:
            error = str(exc)
    active = fields.get("ActiveState", "active" if node.get("active") else "inactive")
    result = fields.get("Result", "")
    if is_sstp_group(node):
        status, error = "Peer-managed", "This node runs through its SSTP peer services."
    elif fields.get("LoadState") not in {None, "loaded"}:
        status, error = "Unavailable", "Service unit: " + fields["LoadState"]
    elif active == "failed" or (active == "inactive" and result not in {"", "success"}):
        status = "Failed"
        error = next((line for line in reversed(logs)
                      if re.search(r"wg-quick failed|AgentError|Error:|permission denied|unable to|not found|already exists",
                                   line, re.I)), "")
        if not error:
            error = next((line for line in reversed(logs)
                          if not re.match(r"^(?:Starting |Started |Stopping |Stopped |Failed to |\S+\.service:|-- )", line)), "")
        error = error or ("systemd result: " + (result or "failed"))
    else:
        status = {"active": "Running", "activating": "Starting", "deactivating": "Stopping",
                  "reloading": "Reloading"}.get(active, "Pending" if node.get("activation_pending") else "Stopped")
        if status == "Pending" and not error:
            error = "Provisioning has not completed."
        if status == "Stopped" and not error:
            error = next((line for line in reversed(logs) if "dependency failed" in line.lower()), "")
    rows = [("Exit", node["label"], "accent"), ("Status", status, "good" if status == "Running" else "danger")]
    if error:
        rows.append(("Reason", error, "danger"))
    if fields.get("ExecMainStatus") not in {None, "", "0"}:
        rows.append(("Process status", fields["ExecMainStatus"], "danger"))
    enabled = fields.get("UnitFileState", "enabled" if node.get("enabled") else "disabled")
    rows.extend([("At boot", enabled.replace("-", " ").capitalize(), "normal"),
                 ("Protocol", node["protocol"], "normal"), ("Endpoint", node.get("endpoint") or "—", "normal"),
                 ("IPv4", node.get("address") or "—", "normal")])
    warnings = []
    if wg_optimization.supported(node):
        rows.extend([("TCP MSS", str(node.get("mss_value", 1240)), "normal"),
                     ("QUIC", "Allowed" if not node.get("block_quic", False) else "Blocked", "normal")])
        for action in ("up", "down"):
            try:
                warning = diagnostic_text(optimization_error(node, action).read_text(encoding="utf-8"))
            except OSError:
                continue
            if warning:
                warnings.append(warning)
        if warnings:
            rows.insert(2, ("Optimization", warnings[0], "danger"))
    entries = [("q", "Back", "Return to exit management", "normal")]
    if error or warnings or logs:
        entries.insert(0, ("l", "Details", "Read the full reason and recent service logs", "normal"))
    while submenu("Status / " + node_id, entries, details=rows) == "l":
        for line in dict.fromkeys([error, *warnings, *logs]):
            if line:
                print(line)
        input("Press Enter to return to Status...")


def menu_node_label(node):
    status = "pending" if node.get("activation_pending") else "active" if node["active"] else "stopped"
    return f"{node['label']} · {node['id']} · {node['protocol']} · {status}"


def menu_export_config(node_id):
    result = menu_operation("export", id=node_id)
    destination = Path(input("Write client config to file: ").strip())
    with open(destination, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as handle:
        handle.write(result["config"])
    if result.get("ca"):
        with destination.with_name(destination.name + ".ca.pem").open("x", encoding="utf-8") as handle:
            handle.write(result["ca"])
    print("Client configuration saved.")


def manage_peer(peer):
    while True:
        peer = menu_operation("get", id=peer["id"])
        choice = submenu("Manage Peer / " + menu_node_label(peer), [
            ("1", "Edit peer", "Edit name and connection settings", "normal"),
            ("2", "Export client config", "Save the client configuration to a file", "normal"),
            ("3", "Remove peer", "Remove this peer from the exit", "danger"),
            ("s", "Status", "View the current exit status", "normal"),
            ("q", "Back", "Return to the peer list", "normal"),
        ])
        if choice in {"", "q"}:
            return
        try:
            if choice == "s":
                show_exit_status(peer)
            elif choice == "1":
                settings = {}
                for key, label, default in (
                    ("label", "Name", ""), ("endpoint", "Endpoint", ""),
                    ("endpoint_port", "Endpoint port", peer["port"]),
                    ("keepalive", "Persistent keepalive", WIREGUARD_KEEPALIVE),
                ):
                    value = input(f"{label} [{peer.get(key, default)}]: ").strip()
                    if value:
                        settings[key] = value
                if settings:
                    menu_operation("update", id=peer["id"], **settings)
                    print("Peer updated.")
            elif choice == "2":
                menu_export_config(peer["id"])
            elif choice == "3" and input("Remove this peer and its credentials? [y/N] ").strip().lower() == "y":
                menu_operation("remove", id=peer["id"])
                print("Peer removed.")
                return
        except (AgentError, OSError) as exc:
            menu_error(exc)


def manage_peers(parent):
    while True:
        info = menu_operation("list")
        if not any(node["id"] == parent["id"] for node in info["server_interfaces"]):
            raise AgentError("This node has been removed.")
        peers = [peer for peer in info["exits"] if peer.get("parent_id") == parent["id"]]
        addresses = [slot["address"] for slot in info["peer_slots"]
                     if slot["parent_id"] == parent["id"] and slot["available"]]
        try:
            choices = [(peer, f"{menu_node_label(peer)} · {peer['address']}") for peer in peers]
            menu = [("a", "Add peer", "Allocate an unused public IPv4", "normal")]
            menu.extend((str(index), description, "Manage this peer", "normal")
                        for index, (_, description) in enumerate(choices, 1))
            menu.append(("q", "Back", "Return to exit management", "normal"))
            choice = submenu(f"Manage Peers / {parent['label']} · {len(addresses)} free IPv4 slots", menu)
            if choice in {"", "q"}:
                return
            if choice == "a":
                if not addresses:
                    raise AgentError("No assigned public IPv4 is available for another peer on this node.")
                address = menu_choice([(address, address) for address in addresses], "IPv4")
                if address is None:
                    continue
                protocol = parent.get("protocol", "wireguard")
                fields = {}
                if protocol == "sstp":
                    slot = next(slot for slot in info["peer_slots"]
                                if slot["parent_id"] == parent["id"] and slot["address"] == address)
                    fields["interface"] = slot["uplinks"][0]
                peer = menu_operation("create", protocol=protocol, parent_id=parent["id"], address=address,
                                      label=input("Peer name: ").strip(), **fields)
                print(f"Peer created: {peer['label']}. Select it to export its client configuration.")
            elif re.fullmatch(r"[0-9]{1,9}", choice) and 1 <= int(choice) <= len(choices):
                manage_peer(choices[int(choice) - 1][0])
            else:
                raise AgentError("Select a valid peer number.")
        except (AgentError, OSError) as exc:
            menu_error(exc)


def manage_node(node):
    actions = {"1": "start", "2": "stop", "3": "restart"}
    while True:
        node = menu_operation("get", id=node["id"])
        parent = node.get("kind") == "interface"
        mss_supported = wg_optimization.supported(node)
        entries = [] if is_sstp_group(node) else [
            ("1", "Start", "Start this exit", "normal"), ("2", "Stop", "Stop this exit", "danger"),
            ("3", "Restart", "Restart this exit", "normal"),
        ]
        entries.extend([
            ("4", "Remove Node", "Remove this exit", "danger"),
            ("5", "Manage Peers" if parent else "Export client config", "Manage this exit's client configuration", "normal"),
            ("s", "Status", "View the current exit status", "normal"),
        ])
        if mss_supported:
            entries.extend([
                ("m", f"TCP MSS · {node.get('mss_value', 1240)}", "Change TCP MSS in both directions", "normal"),
                ("u", "QUIC · " + ("Allowed" if not node.get("block_quic", False) else "Blocked"), "Allow or block UDP port 443 from clients", "normal"),
            ])
        entries.append(("q", "Back", "Return to the node list", "normal"))
        choice = submenu("Manage Exit / " + menu_node_label(node), entries)
        if choice in {"", "q"}:
            return
        try:
            if choice == "s":
                show_exit_status(node)
            elif choice == "u" and mss_supported:
                value = submenu("QUIC / " + node["id"], [
                    ("1", "Allow QUIC", "Permit UDP port 443 through the exit", "normal"),
                    ("2", "Block QUIC", "Reject UDP port 443 from tunnel clients", "normal"),
                    ("q", "Back", "Keep current setting", "normal"),
                ])
                if value in {"1", "2"}:
                    menu_operation("update", id=node["id"], block_quic=value == "2")
            elif choice == "m" and mss_supported:
                value = input("TCP MSS (536–65495, Enter to cancel): ").strip()
                if value:
                    result = menu_operation("update", id=node["id"], mss_enabled=True, mss_value=int(value) if value.isascii() and value.isdigit() and len(value) <= 5 else 0)
                    print(f"TCP MSS saved: {result['mss_value']}")
            elif choice in actions and not is_sstp_group(node):
                result = menu_operation(actions[choice], id=node["id"])
                print(menu_node_label(result))
            elif choice == "4":
                prompt = ("Remove this empty SSTP node?" if is_sstp_group(node) else
                          "Remove this node and all its peers?" if parent else "Remove this node and its client credentials?")
                if input(prompt + " [y/N] ").strip().lower() == "y":
                    menu_operation("remove", id=node["id"], confirm_dependents=parent)
                    print("Node removed.")
                    return
            elif choice == "5":
                if parent:
                    manage_peers(node)
                else:
                    menu_export_config(node["id"])
        except (AgentError, OSError) as exc:
            menu_error(exc)


def menu_error(exc):
    print(exc if isinstance(exc, AgentError) else "Could not read or write the requested file.", file=sys.stderr)


def manage_nodes():
    while True:
        info = menu_operation("list")
        items = [(node, menu_node_label(node)) for node in info["exits"] if node.get("kind") != "peer"]
        if not items:
            print("No nodes configured. Create a WireGuard or SSTP node from the ExitFlow dashboard.")
            return
        try:
            node = menu_choice(items, "Node")
            if node is None:
                return
            manage_node(node)
        except (AgentError, OSError) as exc:
            menu_error(exc)


PING_BINARY = Path("/usr/local/bin/mullvad-ping")


def install_ping():
    if platform.machine() != "x86_64":
        raise AgentError("Mullvad Ping is available for Linux x86-64.")
    asset = "mullvad-ping-linux-amd64"
    print("Downloading Mullvad Ping…", flush=True)
    try:
        release = json.loads(read_url(LATEST, 1024 * 1024))
        tag = release["tag_name"]
        if not re.fullmatch(r"v[0-9]+[.][0-9]+[.][0-9]+", tag):
            raise ValueError
        metadata = next(entry for entry in release["assets"] if entry["name"] == asset)
        binary = read_url(f"{RELEASES}/{tag}/{asset}", 64 * 1024 * 1024)
        if metadata["size"] != len(binary) or metadata.get("digest") != "sha256:" + digest(binary):
            raise ValueError
    except (ValueError, KeyError, TypeError, OSError, StopIteration):
        raise AgentError("Could not download and verify Mullvad Ping from the latest GitHub release.") from None
    with tempfile.TemporaryDirectory(prefix=".mullvad-ping-", dir=PING_BINARY.parent) as temp:
        staged = Path(temp) / PING_BINARY.name
        staged.write_bytes(binary)
        staged.chmod(0o755)
        staged.replace(PING_BINARY)
    print(f"Installed {PING_BINARY}.")


def ping_menu():
    while True:
        try:
            choice = submenu("Ping", [
                ("1", "Install or update Mullvad Ping", "Download the verified release", "normal"),
                ("2", "Run Mullvad Ping", "Measure relay latency", "normal"),
                ("q", "Back", "Return to the main menu", "normal"),
            ])
            if choice in {"q", ""}:
                return
            if choice == "1":
                install_ping()
            elif choice == "2":
                if not PING_BINARY.is_file():
                    print("Select Install or update Mullvad Ping first.")
                    continue
                if not shutil.which("ping", path=PATH):
                    raise AgentError("Install the iputils-ping package, then run Mullvad Ping again.")
                args = [str(PING_BINARY)]
                for option, label in (("--country", "Country"), ("--city", "City")):
                    value = input(f"{label} (Enter for all): ").strip()
                    if value:
                        args.append(f"{option}={value}")
                result = subprocess.run(args, env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}, check=False)
                if result.returncode:
                    print(f"Mullvad Ping exited with status {result.returncode}.")
        except KeyboardInterrupt:
            print("\nMullvad Ping cancelled.")
            return


def tui():
    selected = "1"
    while True:
        info = operate({"action": "list"}, local_admin=True)
        interactive = terminal.interactive() and os.environ.get("TERM", "dumb") != "dumb"
        if interactive:
            info["wireguard"] = shutil.which("wg", path=PATH) is not None
            try:
                running = command("systemctl", "is-active", "exitflow-agent.service", check=False).returncode == 0
                status = "Running" if running else "Stopped"
            except AgentError:
                status = "Unknown"
            choice = terminal.choose(info, agent_version(), status, selected)
            if choice is None:
                interactive = False
        if not interactive:
            print(f"\nExitFlow Server {agent_version()} · {info['host']}")
            print("  ".join(f"[{key}] {label}" for key, label, _, _ in terminal.MENU))
            choice = input("> ").strip().lower()
        if choice == "q":
            return
        selected = choice
        leaving = False
        try:
            if interactive:
                print("\nExitFlow / " + next((row[1] for row in terminal.MENU if row[0] == choice), "Menu"))
            if choice == "d":
                peer_diagnostics.cli(diagnostics_command, ROOT)
                continue
            if choice == "p":
                ping_menu()
                continue
            if choice == "s":
                service_menu(info)
                continue
            if choice == "l":
                print_link()
                continue
            if choice in {"8", "9"}:
                if maintenance("reset" if choice == "8" else "uninstall") and choice == "9":
                    leaving = True
                    return
                continue
            if choice == "7":
                if update_binary():
                    os.execve(BINARY, [str(BINARY)], {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"})
                continue
            if choice == "1":
                manage_nodes()
        except (AgentError, OSError, ValueError, RuntimeError) as exc:
            menu_error(exc)
        finally:
            if interactive and not leaving:
                input("\nPress Enter to return to the menu...")


def repair_peer_egress(interface=None, peer_ip=None, as_json=False, reset_connections=False):
    interface, peer_ip = peer_diagnostics.select_target(diagnostics_command, ROOT, interface, peer_ip, as_json)
    result = repair_peer_egress_result(interface, peer_ip, reset_connections=reset_connections)
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['status']}] Peer {peer_ip}: {result['action']}; expected egress {result['expected_egress_public_ip']}.")
        for reason in result["repaired"]:
            print("Detected drift: " + reason)
        for issue in result["remaining_issues"]:
            print("[FAIL] " + issue)
        print(result["note"])
    return 1 if result["status"] == "FAIL" else 0


def repair_peer_egress_result(interface, peer_ip, context=None, reset_connections=False):
    bulk = context is not None
    if context is None:
        context = {"nodes": nodes(), "interfaces": peer_diagnostics.interfaces(diagnostics_command, ROOT),
                   "hosts": inventory(), "snapshot": peer_egress.snapshot(command), "allowed": {}}
    if interface not in context["interfaces"]:
        raise AgentError("The selected interface is not a live managed WireGuard interface.")
    matches = [n for n in context["nodes"] if n.get("kind") == "peer" and n.get("protocol") == "wireguard" and
               n.get("parent_id") == interface and n.get("remote") == peer_ip]
    if len(matches) != 1:
        raise AgentError("No unique managed WireGuard peer found; refusing repair.")
    peer = matches[0]
    public_ipv4(peer["address"])
    if type(peer.get("table")) is not int or not 1 <= peer["table"] <= 4294967295:
        raise AgentError("Saved peer routing table is invalid; refusing repair.")
    if any(n.get("id") != peer["id"] and n.get("table") == peer["table"] for n in context["nodes"]):
        raise AgentError("Routing table is shared with another managed node; refusing repair.")
    if peer.get("peer_suspended") or peer.get("activation_pending"):
        raise AgentError("Suspended or pending peers cannot be repaired.")
    status = (context.get("statuses") or service_manager.exit_statuses(command, [peer["id"]])).get(peer["id"], {})
    if not status.get("enabled") or status.get("transitioning"):
        raise AgentError("Peer routing unit is disabled, transitioning or unavailable; refusing repair.")
    if interface not in context["allowed"]:
        context["allowed"][interface] = dict(line.split(None, 1) for line in
            command("wg", "show", interface, "allowed-ips").stdout.splitlines() if line.strip())
    peer_egress.verify_identity(command, interface, peer_ip, peer.get("client_public_key"), context["allowed"][interface])
    host = next((h for h in context["hosts"] if h["address"] == peer["address"]), None)
    if not host:
        raise AgentError("The saved public egress IP is not assigned to this server; no fallback IP will be used.")
    path = wireguard_peer_egress(peer["address"], host)
    before = peer_egress.assess(context["snapshot"], peer, path)
    if before["blockers"]:
        raise AgentError(" ".join(before["blockers"]))
    action = "unchanged"
    if before["drift"]:
        # Cache only the inspection pass. Recheck identity, enablement and ownership
        # before any mutation so concurrent edits cannot authorize a stale repair.
        if bulk:
            fresh = nodes()
            if next((n for n in fresh if n.get("id") == peer["id"]), None) != peer or any(
                    n.get("id") != peer["id"] and n.get("table") == peer["table"] for n in fresh):
                raise AgentError("Peer metadata changed during bulk repair; retry this peer.")
            status = service_manager.exit_statuses(command, [peer["id"]]).get(peer["id"], {})
            if not status.get("enabled") or status.get("transitioning"):
                raise AgentError("Peer unit state changed during bulk repair; retry this peer.")
            peer_egress.verify_identity(command, interface, peer_ip, peer["client_public_key"])
            if host not in inventory():
                raise AgentError("Saved public IP assignment changed during bulk repair; refusing repair.")
            before = peer_egress.assess(peer_egress.snapshot(command), peer, path)
            if before["blockers"]:
                raise AgentError(" ".join(before["blockers"]))
        if before["drift"]:
            nat_only = all("SNAT" in reason or "POSTROUTING" in reason for reason in before["drift"])
            if nat_only:
                peer_egress.ensure_snat(command, peer, path)
                action = "snat_updated"
            else:
                service(peer, "restart")
                action = "routing_unit_restarted"
            context["snapshot"] = peer_egress.snapshot(command)
    after = peer_egress.assess(context["snapshot"], peer, path)
    fib = json.loads(command("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", peer_ip,
                             "iif", interface).stdout)
    valid = (bool(fib) and fib[0].get("dev") == path["interface"] and
             str(fib[0].get("table")) == str(peer["table"]))
    issues = after["blockers"] + after["drift"]
    if not valid:
        issues.append("Forwarded FIB lookup still differs; inspect earlier policy rules or packet marks.")
    configuration_status = "FAIL" if issues else "PASS"
    observation = context.get("conntrack", {}).get(peer_ip)
    if observation is None:
        observation = peer_conntrack.read(diagnostics_command, [peer_ip])[peer_ip]
    observation = peer_conntrack.exclude_local(observation, [h["address"] for h in context["hosts"]])
    conntrack_before = peer_conntrack.summary(observation, peer_ip, peer["address"])
    reset_groups = 0
    if reset_connections:
        if not observation["available"]:
            issues.append("conntrack is unavailable; install conntrack and check permissions before using --reset-connections.")
        elif configuration_status == "PASS" and conntrack_before["mismatched_flows"]:
            # Refuse source-address ambiguity across managed peers before deleting flows.
            fresh = nodes()
            if sum(n.get("remote") == peer_ip for n in fresh) != 1:
                raise AgentError("Peer source IP is shared; refusing conntrack reset.")
            if next((n for n in fresh if n.get("id") == peer["id"]), None) != peer:
                raise AgentError("Peer metadata changed; refusing conntrack reset.")
            state_now = service_manager.exit_statuses(command, [peer["id"]]).get(peer["id"], {})
            if not state_now.get("enabled") or state_now.get("transitioning"):
                raise AgentError("Peer unit state changed; refusing conntrack reset.")
            peer_egress.verify_identity(command, interface, peer_ip, peer["client_public_key"])
            local_addresses = peer_conntrack.local_addresses(command)
            observation = peer_conntrack.exclude_local(observation, local_addresses)
            reset_groups = peer_conntrack.reset_mismatched(command, observation, peer_ip, peer["address"])
            observation = peer_conntrack.exclude_local(peer_conntrack.read(diagnostics_command, [peer_ip])[peer_ip], local_addresses)
            if not observation["available"]:
                issues.append("Conntrack reset was requested but its post-reset state could not be verified.")
            if reset_groups:
                action = "conntrack_reset" if action == "unchanged" else action + "+conntrack_reset"
    conntrack_after = peer_conntrack.summary(observation, peer_ip, peer["address"])
    if conntrack_after["mismatched_flows"]:
        issues.append("Kernel conntrack still contains NAT mappings different from the expected egress. " +
                      ("Mappings remain after reset; review current NAT/marking rules and nondefault zones." if reset_connections else
                       "Use --reset-connections to remove only this peer's mismatched default-zone Internet flows, then retest from the client."))
    return {"status": "FAIL" if issues else "PASS", "configuration_status": configuration_status,
            "conntrack_before": conntrack_before, "conntrack_after": conntrack_after, "reset_connection_groups": reset_groups,
            "wireguard_interface": interface, "peer_ip": peer_ip,
            "expected_egress_public_ip": peer["address"], "outbound_interface": path["interface"], "action": action,
            "repaired": before["drift"] if action != "unchanged" else [],
            "pre_repair_evidence": before.get("evidence", []), "remaining_issues": issues,
            "actual_egress_public_ip": "Unverified",
            "note": "Configuration check only; actual egress requires a live-peer probe. "
                    "Old conntrack NAT mappings can persist after repair; establish new client connections."}


def repair_all_peer_egress(interface=None, as_json=False, reset_connections=False):
    live = peer_diagnostics.interfaces(diagnostics_command, ROOT)
    if interface and interface not in live:
        raise AgentError("The selected interface is not a live ExitFlow-managed WireGuard interface.")
    current_nodes = nodes()
    selected = [n for n in current_nodes if n.get("kind") == "peer" and n.get("protocol") == "wireguard"
                and (not interface or n.get("parent_id") == interface)]
    if not selected:
        raise AgentError("No managed WireGuard peers found for bulk repair.")
    statuses = service_manager.exit_statuses(command, [n["id"] for n in selected])
    context = {"nodes": current_nodes, "interfaces": live, "hosts": inventory(), "statuses": statuses,
               "snapshot": None, "allowed": {}}
    eligible_ips = [n["remote"] for n in selected if n.get("remote") and not n.get("peer_suspended") and
                    not n.get("activation_pending") and statuses.get(n["id"], {}).get("enabled") and
                    not statuses.get(n["id"], {}).get("transitioning")]
    context["conntrack"] = peer_conntrack.read(diagnostics_command, eligible_ips) if eligible_ips else {}
    results = []
    for peer in selected:
        execution.check()
        status = statuses.get(peer["id"], {})
        row = {"peer_id": peer["id"], "wireguard_interface": peer.get("parent_id"),
               "peer_ip": peer.get("remote"), "expected_egress_public_ip": peer.get("address"),
               "actual_egress_public_ip": "Unverified"}
        if peer.get("peer_suspended") or peer.get("activation_pending") or not status.get("enabled") or status.get("transitioning"):
            row.update(status="SKIPPED", reason="Peer is suspended, pending, disabled, transitioning, or its unit status is unavailable.")
        elif peer.get("parent_id") not in live:
            row.update(status="FAIL", reason="Managed parent WireGuard interface is not live.")
        else:
            try:
                if context["snapshot"] is None:
                    context["snapshot"] = peer_egress.snapshot(command)
                row.update(repair_peer_egress_result(peer["parent_id"], peer.get("remote", ""), context, reset_connections=reset_connections))
                row["reason"] = "; ".join(row["remaining_issues"]) or (
                    "UNCHANGED: static configuration matches; actual IP/conntrack unverified." if row["action"] == "unchanged" else
                    row["action"] + ": " + "; ".join(row["repaired"]))
                if row.get("reset_connection_groups"):
                    row["reason"] += f" Reset {row['reset_connection_groups']} mismatched conntrack groups."
                evidence = row.get("pre_repair_evidence", [])
                if evidence and row["action"] != "unchanged":
                    row["reason"] += f" Earlier target={evidence[0]['target']} source={evidence[0]['source']} out={evidence[0]['outbound_interface']}."
            except (AgentError, OSError, ValueError, RuntimeError) as exc:
                row.update(status="FAIL", reason=str(exc))
        results.append(row)
        if not as_json:
            reason = "".join(c if c.isprintable() else " " for c in row["reason"])[:320]
            print(f"[{row['status']}] {row['wireguard_interface']} / {row['peer_ip']} -> {row['expected_egress_public_ip']}: {reason}", flush=True)
    counts = {name.lower(): sum(r["status"] == name for r in results) for name in ("PASS", "FAIL", "SKIPPED")}
    summary = {"status": "FAIL" if counts["fail"] else "WARN" if counts["skipped"] else "PASS",
               "counts": counts, "peers": results,
               "note": "Healthy peers are not restarted. NAT-only drift uses a targeted SNAT transaction; routing units restart only for routing drift. Actual egress remains Unverified. "
                       "Existing flows can retain old NAT mappings; establish new client connections."}
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Bulk repair: {counts['pass']} PASS, {counts['fail']} FAIL, {counts['skipped']} SKIPPED.")
        print(summary["note"])
    return 1 if counts["fail"] or not counts["pass"] else 0


def diagnostics_command(*args, **kwargs):
    try:
        return command(*args, **kwargs)
    except AgentError as exc:
        raise RuntimeError("Diagnostic command unavailable.") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=("install", "serve", "http-down", "link", "start", "stop", "restart", "up", "down",
                                                       "reset", "uninstall", "update", "upgrade-installed", "peer-diagnostics", "peer-egress-repair", "host-addresses-up"),
                        help="reset removes all exits; uninstall also removes the agent (typed confirmation required)")
    parser.add_argument("id", nargs="?")
    parser.add_argument("--interface", help="Managed WireGuard interface for peer diagnostics or egress repair")
    parser.add_argument("--reset-connections", action="store_true", help="Explicitly reset only selected peers mismatched conntrack NAT mappings; existing connections may be interrupted")
    parser.add_argument("--all", action="store_true", help="Repair all managed WireGuard peers, optionally limited by --interface")
    parser.add_argument("--peer-ip", help="Internal peer IPv4 address")
    parser.add_argument("--json", action="store_true", help="Machine-readable peer diagnostics or egress repair result")
    parser.add_argument("--wireguard-only", action="store_true")
    parser.add_argument("--version", action="version", version=agent_version())
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require_root()
        action = args.command
        if args.reset_connections and action != "peer-egress-repair":
            raise AgentError("--reset-connections is only valid for peer-egress-repair.")
        if args.all and (action != "peer-egress-repair" or args.peer_ip):
            raise AgentError("--all is only valid for peer-egress-repair and cannot be combined with --peer-ip.")
        if action == "peer-egress-repair" and args.all:
            return repair_all_peer_egress(args.interface, args.json, True) if args.reset_connections else repair_all_peer_egress(args.interface, args.json)
        elif action == "peer-egress-repair":
            return repair_peer_egress(args.interface, args.peer_ip, args.json, True) if args.reset_connections else repair_peer_egress(args.interface, args.peer_ip, args.json)
        elif action == "peer-diagnostics":
            peer_diagnostics.cli(diagnostics_command, ROOT, args.interface, args.peer_ip, args.json)
        elif action is None:
            tui()
        elif action == "update":
            update_binary()
        elif action == "upgrade-installed":
            upgrade_installed_agent()
        elif action == "install":
            wizard(args.wireguard_only)
        elif action == "serve":
            serve_http()
        elif action == "host-addresses-up":
            try:
                host_addresses.restore(ROOT, command)
            except (OSError, ValueError) as error:
                raise AgentError(str(error)) from None
        elif action == "http-down":
            stop_http()
        elif action == "link":
            print_link()
        elif action == "restart":
            restart_http()
        elif action in {"start", "stop"}:
            command("systemctl", action, "exitflow-agent.service")
        elif action in {"reset", "uninstall"}:
            maintenance(action)
        else:
            # A newly swapped binary can receive ExecStopPost before its first serve.
            node = read_node(args.id)
            if wg_optimization.supported(node):
                install_optimization_script()
            return (up if action == "up" else down)(node) or 0
    except (AgentError, OSError, ValueError, RuntimeError, EOFError, KeyboardInterrupt) as exc:
        if args.command in {"up", "down"} and args.id and state.NODE_ID.fullmatch(args.id):
            record_node_error({"id": args.id}, str(exc))
        error = str(exc) if isinstance(exc, (AgentError, ValueError, RuntimeError)) else "ExitFlow operation could not complete."
        if args.command in {"peer-diagnostics", "peer-egress-repair"} and args.json:
            print(json.dumps({"error": error, "status": "UNVERIFIED"}))
        else:
            print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
