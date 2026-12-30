# Peer Diagnostics and Egress Repair

Run as root, or choose **Peer Diagnostics** (`d`) in the ExitFlow menu:

```sh
exitflow peer-diagnostics
exitflow peer-diagnostics --interface efdc1750e5 --peer-ip 10.245.0.26
exitflow peer-diagnostics --interface efdc1750e5 --peer-ip 10.245.0.26 --json
```

Only live WireGuard interfaces recorded as managed interfaces in ExitFlow are
listed or accepted. Country/provider tunnels managed outside ExitFlow are not
listed. Without an interface, select a numbered interface; without a peer IP,
enter it at the prompt. JSON requires both flags and never prompts.

The terminal shows **one compact table for the selected peer**. It includes the
public WireGuard fields, handshake time in UTC, human-readable traffic totals,
expected and actual egress, predicted forwarding route, policy/NAT checks,
forwarding, and saved MSS/QUIC settings. No full-server firewall dump is printed.

JSON schema version 2 also scopes evidence to the selected peer, its routing
table, and potentially overlapping earlier rules. Evidence collections contain
`items` (up to 20 entries) and `omitted` (additional relevant entries). Sibling
peer rules and unrelated routing tables are excluded. Generic rules that may
affect this peer can appear as evidence; their inclusion does not establish that
they match live traffic. Native nftables inventories are not dumped.

A supplied IP must belong to a live peer's AllowedIPs on the selected interface.
Longest-prefix ownership is used; missing/ambiguous ownership is rejected.
The expected egress is the matching saved peer's `address`, never a fallback to
the host's default address. Saved `remote`, `parent_id`, and `client_public_key`
are checked against the live peer. Legacy standalone WireGuard nodes use their
node ID as the interface. SQLite is opened read-only, without state migration.
WireGuard private keys and preshared keys are never requested or printed.

## Verification limits

The FIB result (`from PEER iif INTERFACE` to 1.1.1.1, default packet mark) predicts
routing; it does not execute PREROUTING, FORWARD, SNAT or conntrack. Interface,
table and gateway are labeled as predictions. Static policy presence can PASS;
qualified rules produce WARN. SNAT presence is WARN because rule precedence and
existing conntrack mappings can override it. MSS/QUIC runtime enforcement and
packet/connection marks remain UNVERIFIED.

Actual egress, Internet access and egress matching remain UNVERIFIED without a
cooperating probe in the live peer. This command does not implement an active
probe or infer an actual IP from a host curl. Creating a veth with the same IP
does not reproduce the WireGuard ingress and may disturb active peers if routes
or conntrack are changed. Diagnostics creates no temporary network resources and
makes no networking changes, including on interruption.

Exit code 0 means collection completed, even if a diagnostic check FAILs. Invalid
input or fatal errors return 1, with a JSON error object in JSON mode. Missing
optional evidence produces UNVERIFIED checks.

## Repair the selected peer's egress

The repair command is a separate, explicitly mutating operation:

```sh
exitflow peer-egress-repair
exitflow peer-egress-repair --interface efdc1750e5 --peer-ip 10.245.0.26
exitflow peer-egress-repair --interface efdc1750e5 --peer-ip 10.245.0.26 --json
```

It checks live identity, enablement, saved public IP assignment, the provider
source route, table ownership (protocol 242), and rule priority ownership before
repairing only that peer's detected drift. Matching configuration is left in
place. NAT-only drift uses an exact tagged SNAT update; routing drift uses the
existing ExecStopPost/ExecStart service path to rebuild source policy and its
table default. The shared WireGuard parent and peer keys are preserved.
Exact existing owned policy can be reused if the ownership marker was lost.
Foreign table/priority entries, duplicated managed table assignments, suspended
peers, disabled units, and missing saved public IPs stop the repair; no fallback
public IP is selected and no foreign rule is deleted.

The command then checks live policy/SNAT and the forwarded FIB lookup. Exit code
0/PASS means configuration checks passed and no mismatched eligible conntrack
mapping was observed; actual egress is still Unverified. Remaining drift, an
inconsistent FIB, or an observed NAT mismatch returns 1/FAIL. This does not
flush routing tables, firewall chains or conntrack. Existing flows can retain
old NAT mappings: reconnect the selected client after repair to establish new
flows. Earlier provider policy, native nftables, or custom packet marking may
need separate review if the forwarded path still differs.

## Recovery after adding GRE or restarting peers

A shared fallback to eth0's primary IP can come from missing source-policy or
SNAT rules, higher-priority routing, or an earlier broad MASQUERADE. The Agent's
network reconciliation now inspects live policy/SNAT as well as cached gateway
state. It rebuilds affected enabled peers on route/address changes, and checks
again after 30 seconds without network events to catch firewall-only changes.
Healthy, disabled, suspended and transitioning peers are not restarted. Foreign
ownership conflicts are logged for review rather than overwritten.

No live customer server is modified by publishing this code. Upgrade the Agent
on the target server to use recovery and the repair command. A repair can briefly
interrupt the selected peer's traffic while its routing service is rebuilt.

## Repair all managed peers

```sh
exitflow peer-egress-repair --all
exitflow peer-egress-repair --all --interface efdc1750e5
exitflow peer-egress-repair --all --json
```

Bulk mode does not prompt and cannot be combined with `--peer-ip`. It inspects
eligible managed WireGuard peers sequentially and repairs detected drift, with the same
identity, public-address, routing-ownership and post-repair checks as single-peer
mode. A failure is reported for that peer and the remaining peers are still
processed. Disabled, suspended, pending and transitioning peers are SKIPPED;
they are never enabled by bulk repair. An enabled peer with a missing parent
interface is reported as FAIL. Foreign tables/rules are preserved.

The output has one result per peer and PASS/FAIL/SKIPPED counts. JSON is one
summary object, not multiple concatenated JSON responses. Exit code 1 means at
least one failure or no successfully processed peers; intentional skips alongside
successful repairs produce WARN with exit code 0. Interrupting stops further
repairs. Each repair can briefly interrupt that peer's traffic. Actual public IP
remains Unverified, and established flows can retain their old NAT mapping.

## WireGuard Keepalive defaults

New WireGuard configurations default to **1 second** in both the client profile
and the Agent's server peer configuration. Live peer synchronization sets the
same server interval; the dashboard uses the same default. Explicit stored
values, including 0 (off), remain valid and are preserved. SSTP intervals are
unchanged. Existing client profiles must be updated/reimported to change their
client-side interval; changing the server does not remotely rewrite a client.
Keepalive maintains NAT state during idle periods; it does not guarantee reduced
packet loss or repair routing/SNAT problems.

## Faster inspection and kernel NAT evidence (2.0.140)

Bulk repair shares the routing/NAT snapshot, interface/peer inventory, and
conntrack observation. It no longer runs full Diagnostics per peer. A matching
configuration is reported as `UNCHANGED`, without a service restart. Missing or
shadowed SNAT alone is added/promoted with an exact tagged rule; promotion uses
an atomic `iptables-restore --noflush` transaction. Routing drift still uses the
peer routing service. Mutations recheck identity, enablement and ownership.
Each result includes its action, detected drift and the first potentially
intercepting POSTROUTING rule's target/source/interface. No measured timing gain
on customer servers is claimed.

The `Kernel NAT mappings` row summarizes this peer's observed conntrack reply
addresses and connection marks, without dumping other flows. This is kernel
translation evidence, **not an external public-IP probe**. An existing mapping
to the primary IP can survive routing-unit restarts. A repair now returns FAIL
if inspected eligible flows still have mappings different from the saved egress,
even when `configuration_status` is PASS. Missing conntrack tooling/no eligible
flows remain UNVERIFIED. If the kernel mapping matches the saved IP but the
client still observes the primary IP, investigate upstream NAT and whether the
client probe really uses this peer; another service restart cannot establish
that cause.

For existing servers, install `conntrack` if absent. To explicitly remove only
selected peers' mismatched default-zone Internet NAT mappings:

```sh
apt-get install conntrack
exitflow peer-egress-repair --interface efdc1750e5 --peer-ip 10.245.0.53 --reset-connections
exitflow peer-egress-repair --all --reset-connections
```

This option can interrupt the affected TCP/UDP connections. It uses exact
original peer IP, original public destination, protocol, old reply-destination
IP and zone 0 selectors. Matching expected mappings, other peers, LAN/DNAT flows, destinations assigned
to the server itself, and nondefault zones are preserved. No global conntrack flush is used. It is
never enabled implicitly, including by Diagnostics or periodic reconciliation.
After resetting, establish a new connection from the client and verify its IP.
Nondefault zones and unclassified flows require separate review. A failed reset
or remaining observed mismatch is not reported as repaired.
