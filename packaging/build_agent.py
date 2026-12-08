"""Build the standalone Linux server agent without desktop dependencies."""

from pathlib import Path
import sys

import PyInstaller.__main__


def main():
    if sys.platform != "linux":
        raise SystemExit("Build the agent on Linux for the intended host architecture.")
    root = Path(__file__).resolve().parents[1]
    PyInstaller.__main__.run([
        "--noconfirm", "--clean", "--onefile", "--name", "exitflow-agent",
        "--paths", str(root),
        "--specpath", str(root / "build" / "agent"),
        "--workpath", str(root / "build" / "agent"),
        "--distpath", str(root / "dist"),
        str(root / "agent" / "exitflow_agent.py"),
    ])


if __name__ == "__main__":
    main()
