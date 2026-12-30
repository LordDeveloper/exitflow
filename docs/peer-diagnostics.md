# Peer Diagnostics

Run as root, or choose **Peer Diagnostics** (`d`) in the ExitFlow menu:

```sh
exitflow peer-diagnostics
exitflow peer-diagnostics --interface wg0 --peer-ip 10.245.0.26
exitflow peer-diagnostics --interface wg0 --peer-ip 10.245.0.26 --json
```

Without an interface, all live WireGuard interfaces are numbered. Without a peer
IP, the command prompts for it. JSON requires both flags and never prompts.
A supplied IP must belong to a live peer's AllowedIPs on that interface. Longest
prefix ownership is used. Missing/ambiguous ownership is rejected.

The expected egress address comes from the matching saved ExitFlow peer's
`address`, not the host's default address. Saved `remote`, `parent_id` and
`client_public_key` are checked against the live peer. Legacy standalone
WireGuard nodes use their node ID as the interface. SQLite is opened read-only;
the normal state API is deliberately avoided because it can migrate state.

The report includes live public WireGuard fields, ordered routing rules, all
IPv4 routing tables, a forwarded FIB lookup (`from PEER iif INTERFACE`), NAT,
mangle and filter rules, nftables evidence, forwarding state and saved MSS/QUIC
intent. Handshake is Unix epoch seconds (0 means never); traffic is bytes.

## Verification limits

The FIB result predicts the route to 1.1.1.1 with the default mark; it does not
execute PREROUTING, FORWARD, SNAT or conntrack. Its interface/table/gateway are
predictions. A matching source rule and table default can pass the static policy
check, but do not prove forwarding. Additional selectors produce WARN. SNAT
presence produces WARN because earlier rules or established conntrack state may
bypass it. Full rule snapshots preserve ordering and custom chains for review.
MSS/QUIC runtime enforcement and packet/connection marks are UNVERIFIED.

**This version does not implement an active probe.** Actual egress IP, Internet
access and egress matching are UNVERIFIED, with a reason. There is no host curl
fallback, and no simulated result is reported as a live measurement. A valid
measurement requires a cooperating probe in the actual WireGuard peer or an
equivalently verified ingress path. Creating a veth with the same source IP does
not reproduce the WireGuard ingress interface and may disturb active peers if
routes or conntrack are changed. This command creates no namespace, veth, route,
firewall rule or other temporary network resource, including on interruption.

Exit code 0 means collection completed, even when individual checks FAIL. Invalid
input or fatal collection errors return 1; JSON mode emits a JSON error object.
Missing optional tools produce collection errors and UNVERIFIED checks. The
command never requests WireGuard private keys or preshared keys.

## After adding GRE and restarting peers

A shared fallback to eth0's primary IP suggests missing source-policy rules,
missing per-peer SNAT, a higher-priority routing rule, or an earlier broad
MASQUERADE. Inspect the failed checks and the ordered evidence. Existing
conntrack flows can retain an earlier NAT mapping. Do not flush conntrack or
restart all peers as part of diagnosis. This command makes no repairs and does
not establish the cause without live server evidence.
