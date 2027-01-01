# ExitFlow

ExitFlow is a dashboard for managing MikroTik RouterOS, Mullvad connections, and VPN exits on Linux servers. Desktop apps are available for Windows and Debian/Ubuntu. The web dashboard can also run locally in a browser.

## Downloads

Release files are published on [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases). These links always download the latest release.

| Platform or use | Package | Download |
| --- | --- | --- |
| Windows 10/11, 64-bit | ExitFlow desktop installer | [Exitflow-Windows-x64-Setup.exe](https://github.com/LordDeveloper/exitflow/releases/latest/download/Exitflow-Windows-x64-Setup.exe) |
| Debian/Ubuntu, x86-64 | Desktop `.deb` package | [exitflow-linux-amd64.deb](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-linux-amd64.deb) |
| Debian/Ubuntu server, x86-64 or ARM64 | Agent installer script; detects the architecture automatically | [install-exitflow-agent.sh](https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh) |
| Debian/Ubuntu server, x86-64 | Standalone server agent | [exitflow-agent-linux-amd64](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-agent-linux-amd64) |
| Debian/Ubuntu server, ARM64 | Standalone server agent | [exitflow-agent-linux-arm64](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-agent-linux-arm64) |
| Linux, x86-64 | `mullvad-ping` command-line tool | [mullvad-ping-linux-amd64](https://github.com/LordDeveloper/exitflow/releases/latest/download/mullvad-ping-linux-amd64) |
| Windows, x86-64 | `mullvad-ping` command-line tool | [mullvad-ping-windows-amd64.exe](https://github.com/LordDeveloper/exitflow/releases/latest/download/mullvad-ping-windows-amd64.exe) |

To install a specific version, open [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases) and download the asset from that release. Older releases may not include every file listed above.

## Install the Desktop App

### Windows

Run `Exitflow-Windows-x64-Setup.exe`. The installer creates a Start menu shortcut and launches the app. If Microsoft Edge WebView2 Runtime is not already installed, the installer downloads and installs it. An internet connection is required for this step.

### Debian and Ubuntu

Download the `.deb` package and install it:

```sh
sudo apt install ./exitflow-linux-amd64.deb
```

Launch ExitFlow from the applications menu or run:

```sh
exitflow
```

The desktop package targets x86-64 Debian/Ubuntu. `apt` installs its library dependencies.

## Install the Server Agent

Install the agent on Debian 12 or later, or Ubuntu 22.04 or later, with `systemd`. Supported architectures are x86-64 (`amd64`) and ARM64. The server needs root access, an internet connection, and kernel support for WireGuard. SSTP exits also require access to `/dev/ppp`.

Install the latest release:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest
```

Install or upgrade to a specific version, such as `v2.0.0`:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest
```

The same command upgrades an existing installation and preserves its settings and exit data. The installer detects the server architecture, downloads the binary from the selected release, and verifies its checksum before installation. The installed binary is named `exitflow` and is located at `/usr/local/sbin/exitflow`.

By default, installation prepares WireGuard tools, `iproute2`, and `iptables`, enables IPv4 forwarding, and builds ACCEL-PPP for SSTP in `/opt/exitflow-accel-ppp`. Building ACCEL-PPP can take some time. To install WireGuard support only and skip SSTP and ACCEL-PPP:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest --wireguard-only
```

For a specific release, replace `latest` with its tag:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- v2.0.0 --wireguard-only
```

### Set Up and Connect the Server

After installation, open the agent management menu:

```sh
sudo exitflow
```

At the end of installation, the agent prints a private server enrollment link. In ExitFlow, open **Server Management → Add Server** and paste the link. It contains the connection details and HTTPS certificate fingerprint, so keep it private. Allow the selected TCP management port in your provider firewall or VPS control panel if the agent cannot be reached from outside the server.

The agent discovers IPv4 addresses configured on the server and can provide one WireGuard exit and one SSTP exit per address. Assigning additional addresses to the server and configuring provider networking are the server administrator's responsibility. Allow the selected VPN protocol and port in the provider firewall.

New dashboard profiles start with an empty Nodes view. After an update, nodes associated with this dashboard through owned Peers or saved RouterOS interface links are recovered automatically; explicitly removed nodes stay hidden. Choose **Create WireGuard node** to select one or more existing server nodes that are not already in the list. The picker groups nodes by server, supports search and selecting all results, and offers a separate action to create a new node. The dashboard remembers this list across reloads. Existing dashboard Peer interfaces remain accessible independently of this list.

Removing a node from the dashboard deletes that dashboard's associated Peers from the server in batches and cleans up their RouterOS exits. The server node and other dashboards' Peers remain intact. Connect to the same RouterOS instance before removing a node. Update the server agent to this release for bulk Peer removal; if cleanup fails, the node stays listed so you can retry. The removal dialog shows the current stage, completed server/RouterOS Peer counts, elapsed time and retryable errors. Bulk cleanup rewrites each parent configuration once, stops Peer services in bounded groups, skips redundant server inventory reads for confirmed deletions and synchronizes endpoint routes once after router cleanup.

In a node's Peer manager, **Add Peer with custom IP** accepts an IPv4 even when there are no free listed addresses. Update the agent first. The agent checks all server interfaces and adds a missing address as `/32` on the preferred main-table default-route interface. Existing addresses keep their interface and prefix. The address must be allocated/routed to the server by its provider.

Custom addresses are saved in `/etc/exitflow/host-addresses.json`. The enabled `exitflow-host-addresses.service` restores missing addresses after the network comes online and before the agent/Peer services start. Removing a Peer keeps its host address; uninstalling ExitFlow removes the restoration service and saved configuration.

Enabled WireGuard nodes recover automatically when their service fails or their managed interface disappears. Failed exit services also retry through systemd. Recovery respects disabled units, provisioning in progress and explicit dashboard stops, with a cooldown between monitor attempts. A live, healthy interface is preserved even if systemd temporarily reports its service inactive.

Node cards keep start/stop and restart controls in the icon footer and display the latest error with its timestamp. Status refreshes every 15 seconds while the view is open. Errors persist through recovery and are cached for offline display; private WireGuard keys are redacted. Update the server agent to install the recovery service settings.




To change the agent settings, edit the configuration as root and restart the management service:

```sh
sudoedit /etc/exitflow/.env
sudo exitflow restart
```

The `restart` command applies the settings and prints an updated enrollment link. Agent settings and data are stored in `/etc/exitflow`.

### Update the Agent

To update to the latest release, open the agent menu and select **7 · Update**:

```sh
sudo exitflow
```

The agent downloads the latest release for the server architecture and verifies its checksum. It restarts only the management service; WireGuard and SSTP exit services keep running.

To install or roll back to a specific release, run the installer command above with the desired tag, for example:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- v2.0.0
```

If the agent was installed from a release that predates the Update menu, run the installer once to migrate the binary and services to the current layout.

See [docs/SERVER_AGENT.md](docs/SERVER_AGENT.md) for the full agent installation, exit management, and troubleshooting guide.

## Install and Use Mullvad Ping

Mullvad Ping measures ICMP latency from the machine where it runs and ranks active Mullvad WireGuard relays. Release binaries for Linux and Windows x86-64 include the relay catalog.

On an ExitFlow server, run `sudo exitflow`, choose **Ping**, then choose **Install or update Mullvad Ping**. Choose **Run Mullvad Ping** to test relays. Press Enter at the country and city prompts to include all locations.

On Debian or Ubuntu x86-64, you can also install it directly:

```bash
sudo apt install iputils-ping
curl -fL -o mullvad-ping https://github.com/LordDeveloper/exitflow/releases/latest/download/mullvad-ping-linux-amd64
sudo install -m 755 mullvad-ping /usr/local/bin/mullvad-ping
mullvad-ping --country de --city Frankfurt --top 10
```

On Windows x86-64, download the Ping executable from [Downloads](#downloads). Open PowerShell in its folder and run:

```powershell
.\mullvad-ping-windows-amd64.exe --country de --top 10
```

Omit the filters to test all relays. Use `--help` to see additional options, including `--count` and `--json-out`.

## Update the Desktop App

In the desktop app, select **User menu → Update** to check for a newer release. Compatible releases download changed dashboard files and reload the app. Releases that change the desktop components require the full installer; close ExitFlow and run the new installer. App data is stored separately from the installed executable.

To migrate settings from the browser dashboard to the desktop app, export a backup from the old dashboard and restore it in the desktop app. Re-enter your router password after restoring the backup.

## Features

- Manage RouterOS, connected devices, Mullvad connections, and exit routes
- Configure outbound SSTP connections on RouterOS 7 and assign exits to devices
- Create independent WireGuard and SSTP exits on Linux servers through the agent
- Manage the agent from the ExitFlow dashboard or its server command-line menu
- Run the dashboard as a desktop app or as a local browser service

See the [SSTP architecture](docs/SSTP_ARCHITECTURE.md) and [server setup guide](docs/SSTP_SERVER_SETUP.md) for SSTP design and server configuration details.

## Run the Dashboard from Source

Run the web dashboard from the repository with:

```sh
python server.py
```

To run the desktop app from source on Linux, install `requirements-desktop.txt` in a Python virtual environment:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-desktop.txt
python desktop.py
```

## Releases and Source

Installers and binaries are published on [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases). The repository and source code are available on [GitHub](https://github.com/LordDeveloper/exitflow).

See the [repository architecture](docs/ARCHITECTURE.md) for the application layout.

Use [Peer Diagnostics](docs/peer-diagnostics.md) from the Agent menu or `exitflow peer-diagnostics` to inspect one managed peer in a compact table without changing network settings. Use the separate `exitflow peer-egress-repair` command to rebuild that peer’s routing/SNAT after validation.
