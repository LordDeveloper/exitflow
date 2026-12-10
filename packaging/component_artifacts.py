"""Plan, verify and assemble independently validated CI components."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

from build_inputs import ROOT, classify, emit, fingerprint, identities, tracked_files

SCHEMA = 1
REPOSITORY = "LordDeveloper/exitflow"
WORKFLOW = ".github/workflows/mullvad-ping.yml"
ASSETS = {
    "ping-linux": "mullvad-ping-linux-amd64",
    "ping-windows": "mullvad-ping-windows-amd64.exe",
    "agent-amd64": "exitflow-agent-linux-amd64",
    "agent-arm64": "exitflow-agent-linux-arm64",
    "installer-linux": "exitflow-linux-amd64.deb",
    "installer-windows": "Exitflow-Windows-x64-Setup.exe",
}
BUILD_COMPONENTS = (
    "dashboard", "backend-linux", "backend-windows", "agent-amd64", "agent-arm64",
    "ping-linux", "ping-windows", "desktop-windows", "installer-linux", "installer-windows", "update",
)
WEBVIEW = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def api(endpoint, binary=False):
    result = subprocess.check_output(["gh", "api", endpoint])
    return result if binary else json.loads(result)


def release_for_tag(tag):
    """Return a release by tag, including drafts hidden by the tag endpoint."""
    releases = api(f"repos/{REPOSITORY}/releases?per_page=100")
    for release in releases:
        if release.get("tag_name") == tag:
            return release
    raise ValueError(f"Release {tag} was not found")


def trusted_run(run):
    if (run.get("conclusion") != "success" or run.get("event") not in {"push", "workflow_dispatch"}
            or run.get("path", "").split("@")[0] != WORKFLOW
            or run.get("head_repository", {}).get("full_name", "").lower() != REPOSITORY.lower()):
        return False
    commit = run.get("head_sha", "")
    return bool(re.fullmatch(r"[0-9a-f]{40}", commit)) and subprocess.call(
        ["git", "merge-base", "--is-ancestor", commit, "origin/main"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) == 0


def archive_members(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist() if not name.endswith("/")}


def valid_receipt(receipt, component, identity):
    return (isinstance(receipt, dict) and type(receipt.get("schema")) is int
            and receipt.get("schema") == SCHEMA and receipt.get("component") == component
            and receipt.get("identity") == identity and receipt.get("validated") is True
            and receipt.get("target") == target(component)
            and isinstance(receipt.get("version"), str)
            and bool(re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", receipt["version"])))


def target(component):
    if component == "agent-arm64":
        return "linux-arm64-glibc2.39-python3.12"
    if "windows" in component:
        return "windows-amd64-python3.12"
    if component in {"dashboard", "update", "metadata"}:
        return "portable-runtime-v2"
    return "linux-amd64-glibc2.35-python3.12"


def verify_payload(receipt, data):
    metadata = receipt.get("payload", {})
    if (not isinstance(metadata, dict) or type(metadata.get("size")) is not int
            or metadata["size"] <= 0 or len(data) != metadata["size"] or sha(data) != metadata.get("sha256")):
        raise ValueError(f"Corrupt component: {receipt['component']}")


def dashboard_validation():
    names = {name for name in tracked_files(ROOT) if name.startswith("tests/") and (
        name.endswith((".mjs", ".js", ".ts", ".tsx")) or "browser" in name)}
    return fingerprint(ROOT, names, browser="playwright-1.57.0", node="22.13.0")


def pipeline_validation():
    names = {name for name in tracked_files(ROOT) if name.startswith((".github/workflows/", "tests/", "packaging/"))
             or name in {"agent/release_metadata.py", "src/desktop_update.py"}}
    return fingerprint(ROOT, names, python="3.12.9")


def candidate_inventories():
    """Only successful first-party main/tag workflows may supply production inputs."""
    prefix = f"repos/{REPOSITORY}"
    try:
        release = api(f"{prefix}/releases/latest")
        assets = {asset["name"]: asset for asset in release["assets"]}
        asset = assets.get("exitflow-components.json")
        if asset:
            data = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream", asset["url"]])
            if asset.get("digest") != "sha256:" + sha(data):
                raise ValueError("Release inventory digest mismatch")
            inventory = json.loads(data)
            run = api(f"{prefix}/actions/runs/{inventory['run_id']}")
            if trusted_run(run) and inventory.get("commit") == run["head_sha"]:
                yield inventory, {"kind": "release", "assets": assets, "tag": release["tag_name"]}
    except (subprocess.CalledProcessError, ValueError, KeyError) as error:
        print(f"No compatible persistent release inventory: {error}")
    runs = api(f"{prefix}/actions/workflows/mullvad-ping.yml/runs?status=success&per_page=15")["workflow_runs"]
    for run in runs:
        if not trusted_run(run):
            continue
        artifacts = api(f"{prefix}/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
        available = {artifact["name"]: artifact for artifact in artifacts if not artifact["expired"]}
        inventory_asset = available.get("component-inventory")
        if not inventory_asset:
            continue
        try:
            members = archive_members(api(f"{prefix}/actions/artifacts/{inventory_asset['id']}/zip", binary=True))
            inventory = json.loads(members["exitflow-components.json"])
            if str(inventory["run_id"]) == str(run["id"]) and inventory.get("commit") == run["head_sha"]:
                yield inventory, {"kind": "run", "run_id": run["id"], "artifacts": available}
        except (subprocess.CalledProcessError, ValueError, KeyError, zipfile.BadZipFile) as error:
            print(f"Ignoring unavailable inventory from run {run['id']}: {error}")


def fetch_payload(component, receipt, source):
    if source["kind"] == "release":
        asset = source["assets"].get(f"exitflow-component-{component}.tar.gz")
        if not asset or asset.get("digest") != "sha256:" + receipt["payload"]["sha256"]:
            raise ValueError("Missing or incompatible release component archive")
        data = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream", asset["url"]])
    else:
        asset = source["artifacts"].get(f"component-{component}") or source["artifacts"].get("component-reused")
        if not asset:
            raise ValueError("Component artifact expired or unavailable")
        members = archive_members(api(f"repos/{REPOSITORY}/actions/artifacts/{asset['id']}/zip", binary=True))
        if json.loads(members[f"{component}/receipt.json"]) != receipt:
            raise ValueError("Artifact receipt differs from validated inventory")
        data = members[f"{component}/payload.tar.gz"]
    verify_payload(receipt, data)
    return data


def selected_components(classification, complete):
    selected = set(BUILD_COMPONENTS) if complete else set()
    if classification["frontend"]:
        selected.update(("dashboard", "update"))
    if classification["frontend_tests"]:
        selected.add("dashboard")
    if classification["update"]:
        selected.update(("dashboard", "update"))
    if classification["ping"]:
        selected.update(("ping-linux", "ping-windows"))
    if classification["agent"]:
        selected.update(("agent-amd64", "agent-arm64"))
    if classification["desktop"]:
        selected.update(("backend-linux", "backend-windows", "desktop-windows", "installer-linux", "installer-windows", "dashboard", "update"))
    return selected


def plan(args):
    version = args.version
    if args.release and subprocess.call(["git", "merge-base", "--is-ancestor", "HEAD", "origin/main"]) != 0:
        raise ValueError("Production candidates must come from main")
    if version == "0.0.0":
        try:
            latest = api(f"repos/{REPOSITORY}/releases/latest")["tag_name"]
            major, minor, patch = map(int, latest.removeprefix("v").split("."))
            version = f"{major}.{minor}.{patch + 1}"
        except (subprocess.CalledProcessError, ValueError, KeyError):
            version = "0.0.1"
    complete = args.release or args.full
    if args.release:
        try:
            previous = api(f"repos/{REPOSITORY}/releases/latest")["tag_name"]
            base = subprocess.check_output(["git", "rev-list", "-n", "1", previous], text=True).strip()
        except (subprocess.CalledProcessError, KeyError):
            base = ""
    else:
        base = args.base
    unknown = not base or set(base) == {"0"}
    try:
        changed = subprocess.check_output(["git", "diff", "--name-only", base, "HEAD"], text=True).splitlines() if not unknown else []
    except subprocess.CalledProcessError:
        unknown, changed = True, []
    classification = classify(changed, tracked_files(ROOT), full=args.full or unknown)
    complete |= os.environ.get("GITHUB_REF") == "refs/heads/main" and classification.get("pipeline", False)
    selected = selected_components(classification, complete)
    keys = identities(ROOT, version)
    if "installer-windows" in selected:
        # The evergreen downloader is a packaging input, never a compiler cache key.
        with urllib.request.urlopen(WEBVIEW, timeout=120) as response:
            bootstrapper = response.read(5 * 1024 * 1024)
        if not bootstrapper.startswith(b"MZ"):
            raise ValueError("Invalid WebView2 bootstrapper")
        Path(".ci").mkdir(exist_ok=True)
        Path(".ci/webview2.exe").write_bytes(bootstrapper)
        keys["installer-windows"] = sha((keys["installer-windows"] + sha(bootstrapper)).encode())
    keys["metadata"] = sha(json.dumps(keys, sort_keys=True).encode())
    result = {"schema": SCHEMA, "version": version, "commit": os.environ["GITHUB_SHA"],
              "release": args.release, "classification": classification, "components": {}, "identities": keys}
    for component in selected:
        result["components"][component] = {"identity": keys[component], "build": True, "version": version}
    validated_pipeline = False
    if not args.full and not args.cold and selected and os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        for inventory, source in candidate_inventories():
            validated_pipeline |= inventory.get("validation") == pipeline_validation()
            for component in selected:
                entry = result["components"][component]
                receipt = inventory.get("components", {}).get(component, {})
                if not entry["build"] or not valid_receipt(receipt, component, entry["identity"]):
                    continue
                if tuple(map(int, receipt["version"].split("."))) > tuple(map(int, version.split("."))):
                    continue
                try:
                    # Verify the bytes before deciding to skip a build runner.
                    data = fetch_payload(component, receipt, source)
                except (subprocess.CalledProcessError, ValueError, KeyError, zipfile.BadZipFile) as error:
                    print(f"Rebuild {component}: {error}")
                    continue
                folder = Path("components") / component
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "payload.tar.gz").write_bytes(data)
                write_json(folder / "receipt.json", receipt)
                entry.update(build=False, version=receipt["version"])
            if all(not entry["build"] for entry in result["components"].values()):
                break
    write_json(".ci/plan.json", result)
    values = {component.replace("-", "_"): component in selected and result["components"][component]["build"] for component in BUILD_COMPONENTS}
    values["dashboard_build"] = values["dashboard"]
    dashboard_receipt = Path("components/dashboard/receipt.json")
    validate_frontend = values["dashboard_build"] or (classification["frontend_tests"] and (not dashboard_receipt.is_file()
        or read_json(dashboard_receipt).get("validation") != dashboard_validation()))
    if validate_frontend and not values["dashboard"] and dashboard_receipt.is_file():
        shutil.move("components/dashboard", ".ci/revalidate-dashboard")
        values["dashboard"] = True
    python_required = classification["python"] and (values["backend_linux"] or values["backend_windows"]
        or (not args.release and any(name.startswith("tests/") and name.endswith(".py") for name in changed)))
    values.update(pipeline=classification.get("pipeline", False) and not validated_pipeline, python=python_required,
                  frontend_tests=validate_frontend, any_components=bool(selected),
                  desktop=any(values[name] for name in ("backend_linux", "backend_windows", "desktop_windows", "installer_linux", "installer_windows")),
                  agent_version=version)
    values["ping_matrix"] = json.dumps({"include": [row for row in [
        {"component": "ping-linux", "runner": "ubuntu-22.04", "binary": "dist/mullvad-ping", "asset": ASSETS["ping-linux"]},
        {"component": "ping-windows", "runner": "windows-2022", "binary": "dist/mullvad-ping.exe", "asset": ASSETS["ping-windows"]},
    ] if values[row["component"].replace("-", "_")]]})
    values["agent_matrix"] = json.dumps({"include": [row for row in [
        {"component": "agent-amd64", "runner": "ubuntu-22.04", "arch": "amd64"},
        {"component": "agent-arm64", "runner": "ubuntu-24.04-arm", "arch": "arm64"},
    ] if values[row["component"].replace("-", "_")]]})
    values["ping"] = values["ping_linux"] or values["ping_windows"]
    values["agent"] = values["agent_amd64"] or values["agent_arm64"]
    emit(values)
    summary = "| Component | Action | Identity | Component version |\n| --- | --- | --- | --- |\n"
    for component, entry in sorted(result["components"].items()):
        summary += f"| {component} | {'build' if entry['build'] else 'reuse validated artifact'} | {entry['identity'][:16]} | {entry['version']} |\n"
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
        handle.write(summary if selected else "No application build inputs changed.\n")


def seal(component, payload):
    plan_data = read_json(".ci/plan.json")
    entry = plan_data["components"][component]
    folder = Path("components") / component
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / "payload.tar.gz"
    with tarfile.open(archive, "w:gz", dereference=False) as bundle:
        for path in sorted(Path(payload).iterdir()):
            bundle.add(path, arcname=path.name)
    data = archive.read_bytes()
    receipt = {"schema": SCHEMA, "component": component, "identity": entry["identity"],
               "target": target(component), "version": entry["version"], "validated": True,
               "commit": plan_data["commit"], "run_id": os.environ["GITHUB_RUN_ID"],
               "payload": {"size": len(data), "sha256": sha(data)}}
    if component == "dashboard":
        receipt["validation"] = dashboard_validation()
    write_json(folder / "receipt.json", receipt)


def unpack(component, destination):
    plan_data = read_json(".ci/plan.json")
    folder = Path("components") / component
    receipt = read_json(folder / "receipt.json")
    if not valid_receipt(receipt, component, plan_data["components"][component]["identity"]):
        raise ValueError(f"Incompatible {component} receipt")
    data = (folder / "payload.tar.gz").read_bytes()
    verify_payload(receipt, data)
    Path(destination).mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        bundle.extractall(destination, filter="data")


def inventory():
    plan_data = read_json(".ci/plan.json")
    components = {}
    for component, entry in plan_data["components"].items():
        folder = Path("components") / component
        receipt = read_json(folder / "receipt.json")
        if not valid_receipt(receipt, component, entry["identity"]):
            raise ValueError(f"Required component failed validation: {component}")
        verify_payload(receipt, (folder / "payload.tar.gz").read_bytes())
        components[component] = receipt
    result = {"schema": SCHEMA, "commit": plan_data["commit"], "version": plan_data["version"],
              "run_id": os.environ["GITHUB_RUN_ID"], "components": components,
              "validation": pipeline_validation(),
              "metadata_identity": plan_data["identities"]["metadata"]}
    write_json("inventory/exitflow-components.json", result)
    return result


def assemble():
    manifest = inventory()
    if set(manifest["components"]) != set(BUILD_COMPONENTS):
        raise ValueError("Production release requires every component")
    output = Path("release-files")
    output.mkdir(exist_ok=True)
    for component, receipt in manifest["components"].items():
        shutil.copyfile(Path("components") / component / "payload.tar.gz", output / f"exitflow-component-{component}.tar.gz")
        if component in ASSETS or component == "update":
            with tempfile.TemporaryDirectory() as directory:
                unpack(component, directory)
                if component in ASSETS:
                    name = ASSETS[component]
                    shutil.copyfile(Path(directory) / name, output / name)
                else:
                    shutil.copytree(directory, output, dirs_exist_ok=True)
    shutil.copyfile("inventory/exitflow-components.json", output / "exitflow-components.json")
    shutil.copyfile("packaging/install-exitflow-agent.sh", output / "install-exitflow-agent.sh")
    update = read_json(output / "exitflow-update.json")
    if update["version"] != manifest["version"] or update["compatibility_algorithm"] != "runtime-v2":
        raise ValueError("Incorrect release update compatibility metadata")
    with tempfile.TemporaryDirectory() as directory:
        unpack("dashboard", directory)
        if (Path(directory) / "index.html").read_bytes() != (output / "index.html").read_bytes():
            raise ValueError("Release dashboard differs from validated build")
    for name, metadata in update["files"].items():
        data = (output / name).read_bytes()
        if len(data) != metadata["size"] or sha(data) != metadata["sha256"]:
            raise ValueError(f"Invalid release update file: {name}")
    names = [ASSETS["agent-amd64"], ASSETS["agent-arm64"]]
    write_json(output / "exitflow-agent.json", {"schema_version": 1, "agents": {
        arch: {"version": manifest["components"]["agent-" + arch]["version"],
               "size": (output / ASSETS["agent-" + arch]).stat().st_size,
               "sha256": sha((output / ASSETS["agent-" + arch]).read_bytes())}
        for arch in ("amd64", "arm64")
    }})
    (output / "exitflow-agent-SHA256SUMS").write_text("".join(f"{sha((output / name).read_bytes())}  {name}\n" for name in names), encoding="ascii")
    paths = sorted(path for path in output.rglob("*") if path.is_file() and path.name != "SHA256SUMS")
    (output / "SHA256SUMS").write_text("".join(f"{sha(path.read_bytes())}  {path.relative_to(output).as_posix()}\n" for path in paths), encoding="ascii")


def publish():
    version = read_json(".ci/plan.json")["version"]
    tag = "v" + version
    result = subprocess.run(["gh", "release", "view", tag, "--json", "isDraft"], capture_output=True, text=True)
    if result.returncode == 0:
        if not json.loads(result.stdout)["isDraft"]:
            raise ValueError(f"Release {tag} is already published; refusing a second publication")
    else:
        subprocess.check_call(["gh", "release", "create", tag, "--draft", "--verify-tag", "--generate-notes", "--title", tag])
    # Existing clients obtain unchanged fonts/flags from the manifest's immutable Git commit.
    files = [str(path) for path in Path("release-files").iterdir() if path.is_file()]
    subprocess.check_call(["gh", "release", "upload", tag, *files, "--clobber"])
    release = release_for_tag(tag)
    assets = {asset["name"]: asset for asset in release["assets"]}
    for path in files:
        file = Path(path)
        data = file.read_bytes()
        asset = assets.get(file.name, {})
        if asset.get("size") != len(data) or asset.get("digest") != "sha256:" + sha(data):
            raise ValueError(f"Published asset verification failed: {file.name}")
    subprocess.check_call(["gh", "release", "edit", tag, "--draft=false", "--latest"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "seal", "unpack", "inventory", "assemble", "publish"))
    parser.add_argument("--component")
    parser.add_argument("--path")
    parser.add_argument("--base", default="")
    parser.add_argument("--version", default="0.0.0")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--cold", action="store_true")
    args = parser.parse_args()
    if args.command == "plan":
        plan(args)
    elif args.command == "seal":
        seal(args.component, args.path)
    elif args.command == "unpack":
        unpack(args.component, args.path)
    else:
        globals()[args.command]()


if __name__ == "__main__":
    main()
