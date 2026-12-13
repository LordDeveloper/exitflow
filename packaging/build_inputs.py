"""Dependency classification, exact cache fingerprints and CI measurements."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
NODE_VERSION = "22.13.0"
PYTHON_VERSION = "3.12.9"
PYINSTALLER_VERSION = "6.22.3"
DOTNET_VERSION = "8.0.408"
INNO_VERSION = "6.7.1"
COMPONENTS = (
    "dashboard", "backend-linux", "backend-windows", "agent-amd64", "agent-arm64",
    "ping-linux", "ping-windows", "desktop-windows", "installer-linux",
    "installer-windows", "update", "metadata",
)
# Bump a contract when the corresponding build invocation or output layout changes.
BUILD_CONTRACTS = {
    "dashboard": "vite-single-html-1", "backend": "pyinstaller-onedir-overlay-1",
    "agent": "pyinstaller-onefile-agent-2", "ping": "pyinstaller-onefile-relays-1",
    "desktop": "dotnet-win-x64-self-contained-singlefile-1",
    "installer-linux": "dpkg-deb-root-owner-xz3-1",
    "installer-windows": "inno-lzma2-fast-webview2-1",
    "update": "dashboard-compatibility-manifest-1", "metadata": "component-registry-1",
}
BUILD_LOCK = "packaging/requirements-build.lock"
DEPENDENCIES = {
    "pyinstaller": {"altgraph", "packaging", "pyinstaller-hooks-contrib", "setuptools",
                    "pefile", "pywin32-ctypes"},
    "aiohttp": {"aiohappyeyeballs", "aiosignal", "attrs", "frozenlist", "multidict",
                "propcache", "yarl", "typing-extensions"},
    "aiosignal": {"frozenlist", "typing-extensions"},
    "yarl": {"idna", "multidict", "propcache"},
    "pyside6": {"pyside6-essentials", "pyside6-addons", "shiboken6"},
    "pyside6-essentials": {"shiboken6"},
    "pyside6-addons": {"pyside6-essentials", "pyside6-webengine", "pyside6-pdf", "shiboken6"},
    "pyside6-webengine": {"pyside6-essentials", "pyside6-pdf", "shiboken6"},
    "pyside6-pdf": {"pyside6-essentials", "shiboken6"},
}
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
    requirements = {n for n in available if n.startswith("requirements") or n.endswith((".lock", "-lock.txt"))}
    frontend = {n for n in available if n in FRONTEND_CONFIG or n.startswith(("frontend/", "fonts/", "assets/", "public/"))}
    if component == "frontend":
        selected = frontend
    elif component == "ping":
        selected = {"mullvad-ping.py", "packaging/build_mullvad_ping.py", "storage/relays.json"}
        selected |= {n for n in requirements if "build" in n or "ping" in n}
    elif component == "agent":
        selected = local_imports(root, {n for n in available if n.startswith("agent/") and n.endswith(".py")})
        selected |= {"requirements-agent.txt", "packaging/build_agent.py"}
        selected |= {n for n in available if n.startswith("agent/") and n.endswith(".sh")}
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
    return (selected & available) - {"packaging/build_inputs.py", "packaging/component_artifacts.py"}


def fingerprint(root: Path, names: set[str], **context: str) -> str:
    digest = hashlib.sha256(json.dumps(context, sort_keys=True).encode())
    for name in sorted(names):
        data = (root / name).read_bytes()
        digest.update(name.encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()


def requirement_name(line: str) -> str:
    match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", line)
    return re.sub(r"[-_.]+", "-", match.group().lower()) if match else ""


def marker_matches(marker: str, target: str) -> bool:
    """Evaluate requirement markers for the declared target, never the CI host."""
    environment = {
        "sys_platform": "win32" if target == "windows" else "linux",
        "platform_system": "Windows" if target == "windows" else "Linux",
        "platform_machine": "aarch64" if target == "arm64" else "AMD64" if target == "windows" else "x86_64",
        "os_name": "nt" if target == "windows" else "posix",
        "python_version": ".".join(PYTHON_VERSION.split(".")[:2]), "python_full_version": PYTHON_VERSION,
        "implementation_name": "cpython", "platform_python_implementation": "CPython",
        "implementation_version": PYTHON_VERSION, "extra": "",
    }

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Name) and node.id in environment:
            return environment[node.id]
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BoolOp):
            values = [evaluate(value) for value in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if isinstance(node, ast.Compare):
            left = evaluate(node.left)
            for op, right_node in zip(node.ops, node.comparators):
                right = evaluate(right_node)
                if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) and all(
                    re.fullmatch(r"\d+(?:\.\d+)*", value) for value in (left, right)
                ):
                    left, right = tuple(map(int, left.split("."))), tuple(map(int, right.split(".")))
                operations = {ast.Eq: lambda: left == right, ast.NotEq: lambda: left != right,
                              ast.Lt: lambda: left < right, ast.LtE: lambda: left <= right,
                              ast.Gt: lambda: left > right, ast.GtE: lambda: left >= right,
                              ast.In: lambda: left in right, ast.NotIn: lambda: left not in right}
                if type(op) not in operations:
                    raise ValueError(f"Unsupported requirement marker: {marker}")
                if not operations[type(op)]():
                    return False
                left = evaluate(right_node)
            return True
        raise ValueError(f"Unsupported requirement marker: {marker}")

    return bool(evaluate(ast.parse(marker.strip(), mode="eval")))


def dependency_inputs(root: Path, seeds: set[str], target: str) -> str:
    """Resolve -r includes and hash only applicable constraints in each closure."""
    requirements, packages, constraints = {}, {"pyinstaller"}, set()
    pending = [(name, False) for name in seeds] + [(BUILD_LOCK, True)]
    visited = set()
    while pending:
        name, constraint = pending.pop()
        if (name, constraint) in visited or not (root / name).is_file():
            continue
        visited.add((name, constraint))
        if constraint:
            constraints.add(name)
        else:
            requirements[name] = []
        for line in (root / name).read_text(encoding="utf-8-sig").splitlines():
            line = line.split("#", 1)[0].strip()
            include = re.match(r"^(?:-r\s*|--requirement(?:\s+|=))(.+)$", line)
            limit = re.match(r"^(?:-c\s*|--constraint(?:\s+|=))(.+)$", line)
            if include or limit:
                child = (root / name).parent / (include or limit).group(1).strip()
                child = child.resolve().relative_to(root.resolve()).as_posix()
                pending.append((child, constraint or bool(limit)))
                if not constraint:
                    requirements[name].append(("-c " if limit else "-r ") + child)
            elif line and not constraint:
                requirement, _, marker = line.partition(";")
                if not marker or marker_matches(marker, target):
                    packages.add(requirement_name(requirement))
                    requirements[name].append(line)
    pending_packages = list(packages)
    while pending_packages:
        for dependency in DEPENDENCIES.get(pending_packages.pop(), ()):
            if dependency not in packages:
                packages.add(dependency)
                pending_packages.append(dependency)
    records = []
    for name in sorted(constraints):
        if not (root / name).is_file():
            continue
        for line in (root / name).read_text(encoding="utf-8-sig").splitlines():
            line = line.split("#", 1)[0].strip()
            requirement, _, marker = line.partition(";")
            if requirement_name(requirement) in packages and (not marker or marker_matches(marker, target)):
                records.append((name, line))
    return json.dumps({"requirements": requirements, "constraints": sorted(records)},
                      sort_keys=True, separators=(",", ":"))


BUILD_JOBS = {
    "dashboard": "frontend", "agent": "agent", "ping": "ping",
    "backend": "runtime", "desktop": "native-windows", "installer": "installers",
    "update": "dashboard-update", "metadata": "release",
}
DESKTOP_JOBS = {"runtime", "native-windows", "installers"}
TARGETS = {
    "agent-amd64": {"runner": "ubuntu-22.04", "arch": "amd64"},
    "agent-arm64": {"runner": "ubuntu-24.04-arm", "arch": "arm64"},
    "ping-linux": {"runner": "ubuntu-22.04", "binary": "dist/mullvad-ping"},
    "ping-windows": {"runner": "windows-2022", "binary": "dist/mullvad-ping.exe"},
}


def workflow_inputs(root: Path) -> dict[str, str]:
    """Fingerprint each build recipe independently, including shared env/defaults."""
    recipes = {}
    for workflow in ("mullvad-ping", "desktop-build"):
        path = root / ".github" / "workflows" / (workflow + ".yml")
        if not path.is_file():
            continue
        header, jobs = (re.split(r"^jobs:", path.read_text(encoding="utf-8"), maxsplit=1, flags=re.M) + [""])[:2]
        shared = re.findall(r"^(?:env|defaults):[^\n]*(?:\n[ \t][^\n]*)*", header, re.M)
        sections = re.split(r"^  ([\w-]+):[ \t]*(?:#[^\n]*)?$", jobs, flags=re.M)
        for name, body in zip(sections[1::2], sections[2::2]):
            recipes[workflow, name] = json.dumps([shared, body.strip()], separators=(",", ":"))
    return {
        family: recipes.get(("desktop-build" if job in DESKTOP_JOBS else "mullvad-ping", job), "")
        for family, job in BUILD_JOBS.items()
    }


def identities(root: Path = ROOT, release_version: str = "0.0.0") -> dict[str, str]:
    """Return portable identities for independently reusable compilation outputs."""
    root = Path(root)
    available = set(tracked_files(root))
    result = {}
    recipes = workflow_inputs(root)

    def identity(component, names=(), dependencies=(), **context):
        family = component.split("-")[0]
        if component == "metadata":
            names = set(names) | {"packaging/component_artifacts.py"}

        result[component] = fingerprint(
            root, set(names) & available, component=component,
            dependencies=json.dumps({name: result[name] for name in dependencies}, sort_keys=True),
            recipe=recipes[family], matrix=json.dumps(TARGETS.get(component, {}), sort_keys=True), **context,
        )

    identity("dashboard", inputs("frontend", list(available), root), node=NODE_VERSION,
             os="ubuntu-24.04", target="web", contract=BUILD_CONTRACTS["dashboard"])
    for component, target, family in (
        ("backend-linux", "linux", "backend"), ("backend-windows", "windows", "backend"),
        ("agent-amd64", "linux", "agent"), ("agent-arm64", "arm64", "agent"),
        ("ping-linux", "linux", "ping"), ("ping-windows", "windows", "ping"),
    ):
        seeds = {"requirements-desktop.txt"} if family == "backend" else {"requirements-agent.txt"} if family == "agent" else set()
        constraints = dependency_inputs(root, seeds, target)
        if family == "backend":
            entry = "windows_backend.py" if target == "windows" else "desktop.py"
            names = local_imports(root, {entry, "server.py", "generator.py"})
            names.add("packaging/build_desktop.py")
        elif family == "agent":
            names = local_imports(root, {n for n in available if n.startswith("agent/") and n.endswith(".py")})
            names.add("packaging/build_agent.py")
            names |= {n for n in available if n.startswith("agent/") and n.endswith(".sh")}
        else:
            names = local_imports(root, {"mullvad-ping.py"})
            names |= {"packaging/build_mullvad_ping.py", "storage/relays.json"}
        identity(component, names, constraints=constraints,
                 python=PYTHON_VERSION, pyinstaller=PYINSTALLER_VERSION,
                 os="windows-2022" if target == "windows" else "ubuntu-24.04" if target == "arm64" else "ubuntu-22.04",
                 target="linux-arm64" if target == "arm64" else "win-x64" if target == "windows" else "linux-amd64",
                 contract=BUILD_CONTRACTS[family])
    shell = {n for n in available if n.startswith("packaging/windows/")}
    shell |= {"assets/exitflow.ico", "global.json", "NuGet.config", "nuget.config",
              "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props"}
    identity("desktop-windows", shell, dotnet=DOTNET_VERSION, framework="8.0.15", os="windows-2022", target="win-x64",
             contract=BUILD_CONTRACTS["desktop"])
    overlay = {n for n in available if n.startswith(("assets/", "fonts/", "public/"))}
    manifests = local_imports(root, {"packaging/update_manifest.py"})
    compatibility = {n for n in available if n.startswith(("src/", "storage/")) or n in RUNTIME
                     or n == BUILD_LOCK or n.startswith("requirements") and n.endswith(".txt")}
    compatibility_key = fingerprint(root, compatibility, algorithm="runtime-v2", python="3.12")
    identity("installer-linux", overlay | manifests | local_imports(root, {"packaging/validate_desktop.py", "packaging/build_desktop.py"}) | {"packaging/build_deb.sh"},
              ("backend-linux", "dashboard"), version=release_version, os="ubuntu-22.04",
              compatibility=compatibility_key,
             contract=BUILD_CONTRACTS["installer-linux"])
    identity("installer-windows", overlay | manifests | local_imports(root, {"packaging/validate_desktop.py", "packaging/build_desktop.py"}) | {"packaging/exitflow.iss", "packaging/MicrosoftEdgeWebview2Setup.exe"},
              ("backend-windows", "dashboard", "desktop-windows"), version=release_version, os="windows-2022",
              compatibility=compatibility_key,
             inno=INNO_VERSION, contract=BUILD_CONTRACTS["installer-windows"])
    identity("update", compatibility | manifests | local_imports(root, {"packaging/validate_update.py"}), ("dashboard",), version=release_version,
             python=PYTHON_VERSION, contract=BUILD_CONTRACTS["update"])
    identity("metadata", {"packaging/install-exitflow-agent.sh"}, tuple(result), version=release_version,
             contract=BUILD_CONTRACTS["metadata"])
    return {name: result[name] for name in COMPONENTS}


def classify(changed: list[str], files: list[str], root: Path = ROOT, full: bool = False) -> dict[str, bool]:
    result = dict.fromkeys(("frontend", "frontend_tests", "python", "ping", "agent", "desktop", "update", "pipeline"), full)
    agent_inputs = inputs("agent", files, root)
    for name in changed:
        if name.startswith(("docs/", ".kilo/")) or name.endswith(".md") or name in {".gitignore", "LICENSE"}:
            continue
        if name.startswith(".github/workflows/") or name in {"packaging/build_inputs.py", "packaging/component_artifacts.py"}:
            result["pipeline"] = True
            continue
        if name in {"VERSION", "version.txt", "agent-version.txt", "desktop-version.txt"}:
            result["update"] = True
            continue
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
            result["pipeline"] = True
            if name.endswith((".mjs", ".js", ".ts", ".tsx")) or "browser" in name:
                result["frontend_tests"] = True
            else:
                result["python"] = True
        elif name in {"mullvad-ping.py", "packaging/build_mullvad_ping.py"}:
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
    parser.add_argument("command", choices=("plan", "key", "identities", "start", "summary"))
    parser.add_argument("--base", default="")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--component", choices=("frontend", "ping", "agent", "desktop", *COMPONENTS))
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
    elif args.command == "identities":
        print(json.dumps(identities(ROOT, args.version), sort_keys=True))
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
        elif args.component in COMPONENTS:
            emit({"hash": identities(ROOT, args.version)[args.component]})
        else:
            emit({"hash": fingerprint(ROOT, inputs(args.component, files), version=args.version,
                                      python=PYTHON_VERSION, os=platform.system(), arch=platform.machine(),
                                      pyinstaller=PYINSTALLER_VERSION,
                                      toolchain=args.toolchain)})


if __name__ == "__main__":
    main()
