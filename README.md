# Exitflow

Exitflow is a desktop dashboard for RouterOS and Mullvad.

## Install

Download the package for your system from [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases).

- **Windows x64:** run `Exitflow-Windows-x64-Setup.exe`. Launch Exitflow from the Start menu. Setup installs Microsoft Edge WebView2 when needed, which requires an internet connection.
- **Debian/Ubuntu x86-64:** install `exitflow-linux-amd64.deb` with your package manager or run `sudo apt install ./exitflow-linux-amd64.deb`. Launch Exitflow from the applications menu.

Exitflow opens the dashboard in its own window and starts its internal service automatically. Use **منوی کاربر → به‌روزرسانی** to check GitHub for updates. Compatible releases download only the changed dashboard files and reload the window. Releases that change the desktop application or service still use the full installer. Close Exitflow before installing the update. Installed versions keep their data in a per-user folder, separate from the installed executable.

To move from the Python/browser dashboard to the desktop app, export settings using **پشتیبان‌گیری** in the old dashboard, then restore the archive in the desktop app. Re-enter your router password after importing.

## Run from source or release a build

Run `python server.py` to use the browser dashboard as before. On Linux, install `requirements-desktop.txt` in a virtual environment and run `python desktop.py` to launch the desktop app from source. The Windows desktop host is built with .NET 8 and runs the packaged Python service. Existing Windows upgrades preserve the SQLite database. WebView2 has its own browser profile, so sign in again after upgrading from the Qt-based version.

Push a version tag such as `v1.1.0` to build and smoke-test both desktop installers on GitHub Actions. The release also includes the existing mullvad-ping binaries.

## RouterOS SSTP

Use **SSTP Interfaces** to configure outbound SSTP connections on RouterOS 7, then select an exit for a device in the existing Clients tab. See the [SSTP architecture](docs/SSTP_ARCHITECTURE.md) and [server setup guide](docs/SSTP_SERVER_SETUP.md).

## Linux server agent

Install the standalone agent on a Debian or Ubuntu VPN server to create independent WireGuard and SSTP exits for its IPv4 addresses. Manage them from the server TUI or from ExitFlow over authenticated HTTPS. See the [server agent installation and management guide](docs/SERVER_AGENT.md).
