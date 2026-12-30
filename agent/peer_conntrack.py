"""Read kernel NAT evidence; reset only explicitly selected, mismatched IPv4 flows."""
import ipaddress
import re


def read(run, peer_ips):
    wanted = set(peer_ips)
    if not wanted:
        return {}
    args = ["conntrack", "-L", "-f", "ipv4", "-o", "extended"]
    if len(wanted) == 1:
        args += ["--orig-src", next(iter(wanted))]
    try:
        result = run(*args, check=False, timeout=10)
        if result.returncode:
            raise ValueError("conntrack unavailable")
    except (OSError, ValueError, RuntimeError):
        return {ip: {"available": False, "flows": []} for ip in wanted}
    by_peer = {ip: {"available": True, "flows": []} for ip in wanted}
    for line in result.stdout.splitlines():
        src = re.findall(r"\bsrc=([0-9.]+)", line)
        dst = re.findall(r"\bdst=([0-9.]+)", line)
        proto = re.search(r"(?:^|\s)(tcp|udp)\s+", line)
        if len(src) != 2 or len(dst) != 2 or src[0] not in wanted or not proto:
            continue
        try:
            if not ipaddress.IPv4Address(dst[0]).is_global or src[1] != dst[0]:
                continue  # Exclude LAN/DNAT flows; do not infer their egress.
            ipaddress.IPv4Address(dst[1])
        except ValueError:
            continue
        zone = re.search(r"\bzone=(\d+)", line)
        mark = re.search(r"\bmark=(\d+)", line)
        by_peer[src[0]]["flows"].append({"destination": dst[0], "translated_ip": dst[1],
            "protocol": proto.group(1), "zone": int(zone.group(1)) if zone else 0,
            "mark": int(mark.group(1)) if mark else None})
    return by_peer


def summary(observation, peer_ip, expected):
    flows = observation["flows"]
    addresses, marks = {}, {}
    for flow in flows:
        ip = flow["translated_ip"]
        addresses[ip] = addresses.get(ip, 0) + 1
        mark = str(flow["mark"]) if flow["mark"] is not None else "unknown"
        marks[mark] = marks.get(mark, 0) + 1
    wrong = [f for f in flows if f["translated_ip"] != expected]
    return {"status": "UNVERIFIED" if not observation["available"] or not flows else "WARN" if wrong else "PASS",
            "flows_observed": len(flows), "mismatched_flows": len(wrong),
            "translated_addresses": dict(list(addresses.items())[:20]), "translated_addresses_omitted": max(0, len(addresses) - 20), "connection_marks": dict(list(marks.items())[:20]),
            "classification": "Kernel conntrack NAT mappings, not external public-IP verification",
            "reason": "conntrack unavailable or no eligible live Internet flows" if not observation["available"] or not flows else
                      "Kernel NAT mappings differ from saved egress; stale flows or a different NAT rule may be responsible." if wrong else
                      "Observed kernel NAT mappings match; external egress remains Unverified."}


def reset_mismatched(run, observation, peer_ip, expected):
    """Keep matching flows, other peers, LAN/DNAT and nondefault zones untouched."""
    groups = {(f["protocol"], f["destination"], f["translated_ip"]) for f in observation["flows"]
              if f["translated_ip"] != expected and f["zone"] == 0}
    for proto, destination, translated in sorted(groups):
        result = run("conntrack", "-D", "-f", "ipv4", "-p", proto, "--orig-src", peer_ip,
                     "--orig-dst", destination, "--reply-dst", translated, "--zone", "0", check=False, timeout=10)
        message = (result.stdout or "") + (getattr(result, "stderr", "") or "")
        if result.returncode and not (result.returncode == 1 and "0 flow entries have been deleted" in message):
            raise RuntimeError("Could not reset selected mismatched conntrack entries; no global flush was attempted.")
    return len(groups)


def exclude_local(observation, local_addresses):
    """Public IPs assigned to this server are INPUT destinations, not Internet egress."""
    local = set(local_addresses)
    return {"available": observation["available"],
            "flows": [flow for flow in observation["flows"] if flow["destination"] not in local]}


def local_addresses(run):
    """Include loopback and tunnel addresses too before any connection deletion."""
    import json
    rows = json.loads(run("ip", "-j", "-4", "address", "show", timeout=10).stdout)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise RuntimeError("Cannot verify local destinations; refusing conntrack reset.")
    return [address["local"] for row in rows for address in row.get("addr_info", []) or []
            if isinstance(address, dict) and address.get("local")]
