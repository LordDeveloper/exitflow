# SSTP diagnostics

Use **SSTP Interfaces → Ping and diagnostics**. Endpoint ping checks ICMP from the physical uplink to the pinned public IPv4 address. PPP peer ping checks the negotiated remote address inside SSTP. Destination ping checks a chosen IPv4 target through the established tunnel. Compare these separately. A server may block ICMP while still accepting SSTP, and the game server's path can differ from each probe.

Diagnostics reports native connection state, TLS policy, expected CA, PPP monitor data where available, endpoint and tunnel routes, NAT/DNS, FastTrack ordering, and address-list conflicts. RouterOS log entries are reduced to error categories. A running PPP session implies that TCP, TLS and authentication completed. When PPP is down, confirm TCP reachability and inspect server TLS/PPP logs for the stage of failure. Separate RouterOS TCP/TLS probes and live DNS re-resolution are pending.

| Signal | Check |
| --- | --- |
| Direct route inactive | Confirm gateway is on the selected interface and the WAN is up. Verify that a main route exists for the initial output lookup. |
| TLS category | Check router time, certificate expiry, trusted issuer, and pinned IPv4 subject alternative name. |
| Authentication category | Check PPP username, server account limits, service, and authentication type on each side. |
| PPP running but no egress | Check the selected routing table, PPP pool, server forwarding policy, source NAT, and server return traffic. |
| Small probes work and large packets fail | Repeat destination probes with progressively larger payloads and DF. Check PMTU ICMP and negotiate lower MTU/MRU if needed. |
| Only traffic from the device fails | Check device IP/MAC, address-list membership, NAT ordering, and alternate gateways. |

Live polling uses the dashboard timer, with a six-second SSTP sample interval while the tab is visible and a longer inventory interval otherwise. RTT, loss, and jitter reflect the latest user-run probe. Rate is unavailable until two counter samples are present. Reconnect counts and card uptime are observations for the active dashboard session and can miss transitions between polls. The diagnostic monitor shows RouterOS PPP uptime when returned. Automatic authenticated UDP echo measurements are pending.
