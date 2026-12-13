"""Build the standalone Linux server agent without desktop dependencies."""

import argparse
from pathlib import Path
import re
import sys
import tempfile

import PyInstaller.__main__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", default="0.0.0")
    args = parser.parse_args()
    if sys.platform != "linux":
        raise SystemExit("Build the agent on Linux for the intended host architecture.")
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", args.version):
        parser.error("Use a release version such as 1.2.40.")
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as work:
        version_file = Path(work) / "agent-version.txt"
        version_file.write_text(args.version + "\n", encoding="ascii")
        PyInstaller.__main__.run([
            "--noconfirm", "--clean", "--onefile", "--name", "exitflow-agent",
            "--paths", str(root),
            "--add-data", f"{version_file}:.",
            "--add-data", f"{root / 'agent' / 'scripts' / 'wg-optimize.sh'}:agent/scripts",
            "--specpath", str(root / "build" / "agent"),
            "--workpath", str(root / "build" / "agent"),
            "--distpath", str(root / "dist"),
            str(root / "agent" / "exitflow_agent.py"),
        ])


if __name__ == "__main__":
    main()
