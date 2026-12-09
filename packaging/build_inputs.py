"""Dependency classification, exact cache fingerprints and CI measurements."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
NODE_VERSION = "22.13.0"
PYTHON_VERSION = "3.12.9"
PYINSTALLER_VERSION = "6.22.3"
FRONTEND_CONFIG = {
    "index.html", "package.json", "package-lock.json", "vite.config.ts",
    "tsconfig.json", "postcss.config.js", "tailwind.config.js", "eslint.config.js",
}
RUNTIME = {"server.py", "desktop.py", "windows_backend.py", "generator.py"}


def tracked_files(root: Path) -> list[str]:
    data = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root,
    )
    return sorted({name for name in data.decode().split("\0") if name and (root / name).is_file()})


def local_imports(root: Path, seeds: set[str]) -> set[str]:
    """Include transitive local imports, including `from package import module`."""
    pending = list(seeds)
    result = set()
    while pending:
        name = pending.pop()
        if name in result or not (root / name).is_file():
            continue
        result.add(name)
        if not name.endswith(".py"):
            continue
        tree = ast.parse((root / name).read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = Path(name).parent.parts
                    base = ".".join((*parts[:len(parts) - node.level + 1], base)).strip(".")
                modules = [base, *(f"{base}.{alias.name}" for alias in node.names)]
            for module in modules:
                parts = module.split(".")
                for length in range(1, len(parts) + 1):
                    stem = "/".join(parts[:length])
                    for candidate in (stem + ".py", stem + "/__init__.py"):
                        if (root / candidate).is_file() and candidate not in result:
                            pending.append(candidate)
    return result


def inputs(component: str, files: list[str], root: Path = ROOT) -> set[str]:
    available = set(files)
    tooling = {n for n in available if n.startswith(".github/workflows/")}
    tooling.add("packaging/build_inputs.py")
    requirements = {n for n in available if n.startswith("requirements") or n.endswith((".lock", "-lock.txt"))}
    frontend = {n for n in available if n in FRONTEND_CONFIG or n.startswith(("frontend/", "fonts/", "assets/", "public/"))}
    if component == "frontend":
        selected = frontend
    elif component == "ping":
        selected = {"mullvad-ping.py", "build_mullvad_ping.py", "storage/relays.json"}
        selected |= {n for n in requirements if "build" in n or "ping" in n}
    elif component == "agent":
        selected = local_imports(root, {n for n in available if n.startswith("agent/") and n.endswith(".py")})
        selected |= {"requirements-agent.txt", "packaging/build_agent.py"}
        selected |= {n for n in requirements if "build" in n or "agent" in n}
    elif component == "desktop":
        if not (root / "web-dist/index.html").is_file():
            raise FileNotFoundError("Download the compiled dashboard before hashing desktop inputs")
        available.add("web-dist/index.html")
        selected = frontend | RUNTIME | requirements
        selected.add("web-dist/index.html")
        selected |= {n for n in available if n.startswith(("src/", "storage/", "packaging/"))}
    else:
        raise ValueError(component)
    return (selected | tooling) & available


def fingerprint(root: Path, names: set[str], **context: str) -> str:
    digest = hashlib.sha256(json.dumps(context, sort_keys=True).encode())
    for name in sorted(names):
        data = (root / name).read_bytes()
        digest.update(name.encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()


def classify(changed: list[str], files: list[str], root: Path = ROOT, full: bool = False) -> dict[str, bool]:
    result = dict.fromkeys(("frontend", "frontend_tests", "python", "ping", "agent", "desktop", "update"), full)
    agent_inputs = inputs("agent", files, root)
    for name in changed:
        if name.startswith(("docs/", ".kilo/")) or name.endswith(".md") or name in {".gitignore", "LICENSE"}:
            continue
        if name.startswith(".github/workflows/") or name == "packaging/build_inputs.py":
            return dict.fromkeys(result, True)
        if name == "packaging/requirements-build.lock":
            result["agent"] = result["desktop"] = result["ping"] = result["python"] = True
            continue
        if name in FRONTEND_CONFIG or name.startswith(("frontend/", "public/")):
            result["frontend"] = result["frontend_tests"] = result["update"] = True
        elif name.startswith(("fonts/", "assets/flags/")):
            result["frontend"] = result["frontend_tests"] = result["update"] = True
        elif name.startswith("assets/"):
            result["frontend"] = result["frontend_tests"] = result["update"] = result["desktop"] = True
        elif name.startswith("tests/"):
            if name.endswith((".mjs", ".js", ".ts", ".tsx")) or "browser" in name:
                result["frontend"] = result["frontend_tests"] = result["update"] = True
            else:
                result["python"] = True
        elif name in {"mullvad-ping.py", "build_mullvad_ping.py"}:
            result["ping"] = result["python"] = True
        elif name.startswith("agent/"):
            result["agent"] = result["python"] = True
        elif name == "requirements-agent.txt" or name in agent_inputs:
            result["agent"] = result["desktop"] = result["python"] = True
        elif name.startswith(("src/", "storage/", "packaging/", "requirements")) or name in RUNTIME:
            result["desktop"] = result["python"] = True
            if name.startswith("src/") and name.endswith(".py") and name not in files:
                # A deleted module can no longer be resolved from the current import tree.
                result["agent"] = True
            if name == "storage/relays.json":
                result["ping"] = True
            if name == "packaging/build_agent.py" or "build" in name and name.startswith("requirements"):
                result["agent"] = result["ping"] = True
        else:
            # Unknown non-documentation inputs fail safe rather than silently skip CI.
            return dict.fromkeys(result, True)
    result["update"] |= result["desktop"]
    result["frontend"] |= result["desktop"]
    result["python"] |= result["desktop"]
    return result


def emit(values: dict) -> None:
    text = "\n".join(f"{key}={str(value).lower() if isinstance(value, bool) else value}" for key, value in values.items())
    print(text)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "key", "start", "summary"))
    parser.add_argument("--base", default="")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--component", choices=("frontend", "ping", "agent", "desktop"))
    parser.add_argument("--version", default="0.0.0")
    parser.add_argument("--toolchain", default="")
    parser.add_argument("--started", type=float, default=0)
    parser.add_argument("--cache", default="n/a")
    parser.add_argument("--path", action="append", default=[])
    args = parser.parse_args()
    if args.command == "start":
        emit({"time": time.time()})
    elif args.command == "summary":
        size = sum(p.stat().st_size for name in args.path for p in Path(name).rglob("*") if p.is_file())
        elapsed = round(time.time() - args.started, 1) if args.started else 0
        message = f"| {os.environ.get('GITHUB_JOB', 'build')} | {elapsed}s | {args.cache} | {size} |\n"
        print(message)
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
                handle.write("| Job | Duration | Exact cache hit | Artifact bytes |\n| --- | --- | --- | ---: |\n" + message)
    else:
        files = tracked_files(ROOT)
        if args.command == "plan":
            full = args.full or not args.base or set(args.base) == {"0"}
            changed = []
            if not full:
                try:
                    changed = subprocess.check_output(["git", "diff", "--name-only", "-z", args.base, "HEAD"], cwd=ROOT).decode().split("\0")
                except subprocess.CalledProcessError:
                    full = True
            values = classify(list(filter(None, changed)), files, full=full)
            values.update(node=NODE_VERSION, python_version=PYTHON_VERSION, pyinstaller=PYINSTALLER_VERSION)
            values["frontend_hash"] = fingerprint(ROOT, inputs("frontend", files), node=NODE_VERSION)
            emit(values)
        else:
            emit({"hash": fingerprint(ROOT, inputs(args.component, files), version=args.version,
                                      python=sys.version, os=platform.system(), arch=platform.machine(),
                                      image=os.environ.get("ImageVersion", ""), pyinstaller=PYINSTALLER_VERSION,
                                      toolchain=args.toolchain)})


if __name__ == "__main__":
    main()
