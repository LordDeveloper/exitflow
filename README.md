# Exitflow

Exitflow is a desktop dashboard for RouterOS and Mullvad.

## Install

Download the package for your system from [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases).

- **Windows x64:** run `Exitflow-Windows-x64-Setup.exe`. Launch Exitflow from the Start menu.
- **Debian/Ubuntu x86-64:** install `exitflow-linux-amd64.deb` with your package manager or run `sudo apt install ./exitflow-linux-amd64.deb`. Launch Exitflow from the applications menu.

Exitflow opens the dashboard in its own window and starts its internal service automatically. Use **برنامه → بررسی به‌روزرسانی…** to check GitHub for a newer installer. Close Exitflow before installing the update. Installed versions keep their data in a per-user folder, separate from the installed executable.

To move from the Python/browser dashboard to the desktop app, export settings using **پشتیبان‌گیری** in the old dashboard, then restore the archive in the desktop app. Re-enter your router password after importing.

## Run from source or release a build

Run `python server.py` to use the browser dashboard as before. To run the desktop app from source, install `requirements-desktop.txt` in a virtual environment and run `python desktop.py`.

Push a version tag such as `v1.1.0` to build and smoke-test both desktop installers on GitHub Actions. The release also includes the existing mullvad-ping binaries.
