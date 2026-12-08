# ExitFlow Server Agent

The Linux agent registers IPv4 addresses of an ordinary server as separate VPN exits. Each exit has its own ID, systemd service, client credential, tunnel subnet, and source NAT. A host IPv4 can provide one WireGuard exit and one SSTP exit. Clients assigned to different exits reach the Internet using the corresponding addresses.

## Install

Run the installer on Debian 12+ or Ubuntu 22.04+ with systemd. The ARM64 build uses Ubuntu 24.04 and requires a compatible glibc. A normal VM is suitable. The host needs WireGuard kernel support and, for SSTP, PPP and access to /dev/ppp.

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest
```

The installer selects the binary for the host CPU, verifies the downloaded checksum, and installs the command at /usr/local/sbin/exitflow without asking questions. It installs WireGuard tools, iproute2 and iptables, enables IPv4 forwarding, and registers the systemd services. The standard installation builds pinned ACCEL-PPP under /opt/exitflow-accel-ppp. Append `--wireguard-only` after the release argument to skip it.

The last line is the private enrollment link. Paste it into **Server management → Add server** in ExitFlow. Defaults are a randomly generated user, password, and PSK, and a random available TCP port for HTTPS. If the management address must differ from the host's public IPv4, set the environment when starting the installer, for example:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo env EXITFLOW_PUBLIC_HOST=agent.example EXITFLOW_PORT=9443 bash -s -- latest
```

Allow the management TCP port in the provider firewall if required. The installer opens the selected port in the host's iptables rules. The generated self-signed HTTPS certificate is verified by its SHA-256 fingerprint in the enrollment link. Links without a fingerprint require a certificate trusted by the dashboard system. TLS encrypts requests, including exported VPN credentials.

Change the credentials, bind IPv4, management host, or port in the root-only `/etc/exitflow/.env`. Values are literal and do not require quotes. Run `sudo exitflow restart` to apply the new settings and print the updated URL. Re-enroll with the new link. Reinstalling preserves the existing settings. Configuration from the earlier SSH build is migrated from `/etc/exitflow-agent`, and the old path remains a symlink for existing SSTP certificate references.

## Add a server and exits

1. Configure each assigned IPv4 in the VPS provider and the operating system. On a multihomed host, configure the peer IP's source route through its intended physical gateway. The agent discovers configured addresses. It leaves provider networking and secondary IP attachment to the host administrator.
2. In the ExitFlow desktop or local dashboard, open **Server management → Ordinary server · Manual node**. The Server management button is also on the MikroTik login screen. Paste the displayed enrollment link. The same operations are available on the server in `sudo exitflow`.
3. In the WireGuard or SSTP section, choose **Create peer** and select an available IPv4, or click the empty slot for a specific IP. Each configured IPv4 has one independent slot per protocol. For example, two IPs with two WireGuard peers and one SSTP peer leave the other IP's SSTP slot empty. Creating a peer never adds an IP to Linux. WireGuard needs a unique UDP port across the entire Linux host. SSTP binds to its selected local IPv4, so multiple local IPs can use TCP 443 if each socket is free. If the provider DNATs a public address to the selected local address, enter that public address as the client endpoint and allow the tunnel protocol and port in the provider firewall.
4. For SSTP, supply the existing PEM certificate chain and unencrypted server key paths or leave both blank to generate a dedicated CA and leaf certificate. For the generated certificate, download and import the CA into MikroTik and mark it Trusted. The generated leaf lasts 397 days. Before expiration, plan a replacement exit or use a maintained certificate. The agent validates the certificate against the public endpoint's IP SAN. SSTP clients use MS-CHAPv2. The listener accepts authenticated clients from changing upstream IPs. Use provider firewall restrictions if your client source ranges are stable.
5. Export the client config, or use **Add to MikroTik** while signed into a router. WireGuard uses the existing config importer. For SSTP, the button opens the existing editor with server fields populated. Choose the MikroTik's direct uplink and gateway before saving. Finally assign your client device in the Clients tab.

The dashboard stores the enrollment secret in its local application database and does not include it in dashboard backup exports. The server registry API shows only labels and addresses. Keep the enrollment link private. The server-side TUI remains available with `sudo exitflow`.

## Interface management API

The authenticated agent exposes these HTTPS routes. Requests use the existing ExitFlow enrollment credentials. Responses use the same JSON result/error envelope as the desktop integration.

| Method and route | Operation |
| --- | --- |
| `GET /api/interfaces` | List managed interfaces (one peer/node each), Linux IPv4 addresses, and per-protocol slots |
| `POST /api/interfaces` | Create using `label`, `protocol`, `address`, and the Linux uplink `interface`. Optional fields are `endpoint`, `port`, and SSTP `cert` and `key`. |
| `GET /api/interfaces/{id}` | Read a peer and its current status |
| `PATCH /api/interfaces/{id}` | Edit `label`, `endpoint`, or `port`. Send a separate boolean `enabled` update to start or stop the peer. |
| `DELETE /api/interfaces/{id}` | Remove the peer and free its slot |
| `POST /api/interfaces/{id}/restart` | Restart the running peer |
| `GET /api/interfaces/{id}/config` | Export client configuration and a generated CA, when present |

The local IPv4 and protocol identify a slot. To move a peer to a different slot, create a peer there. Endpoint and port changes keep existing peer keys. Re-export and update any clients already using the previous connection details. An updated SSTP endpoint must be covered by the installed certificate. Older dashboards can still use the legacy agent route.

## Update the server agent

Open the management menu with `sudo exitflow` and choose **7 · Update**. The agent checks the latest published GitHub release, selects the binary for the host CPU, and verifies its SHA-256 checksum. After replacing the executable it restarts the HTTPS management service and reopens the menu. If the restart fails, it restores the previous executable and attempts to restart that service. The update does not restart the WireGuard or SSTP exit units.

To upgrade from a release that predates the menu update option, run the installer above once.

## Agent data

The Python asyncio API stores peer metadata in `/etc/exitflow/agent.sqlite3`. Existing peer metadata is imported from `exits/*/node.json` on first startup. WireGuard and SSTP configuration and credential files remain in their per-peer directories, and HTTPS listener settings remain in `.env`.

## Host configuration and troubleshooting

The agent matches the tunnel peer's private /32 and ingress interface, then uses a dedicated routing table and applies SNAT to the selected IPv4. It adds tagged rules with iptables and removes those rules when an exit stops. It leaves existing host rules installed. A separate nftables chain or firewall manager can still drop traffic, or clear rules during a reload. Check the relevant INPUT, FORWARD and POSTROUTING policies as well as provider firewall rules. Restart the affected exit after a firewall reload that removed its rules. The default private pool comes from 10.245.0.0/16. Route tables and rules use priorities starting at 10000 and collision checks protect existing host policies.

Check the exit service with `systemctl status exitflow-exit@<id>` or `journalctl -u exitflow-exit@<id>`. Credentials and metadata are stored under /etc/exitflow with root-only permissions. Stopping an exit preserves its credentials. Removing it deletes its local credentials and disables its service, so disconnect or remove the corresponding MikroTik interface separately.

The agent manages Linux VPN endpoints. Existing Mullvad and WireGuard management in the dashboard remains independent.
