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
import time
import urllib.request
import zipfile

from build_inputs import ROOT, TARGETS, classify, emit, fingerprint, identities, tracked_files

SCHEMA = 2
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
ASSEMBLIES = {"installer-linux", "installer-windows", "update"}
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
            and receipt.get("status") == "success"
            and re.fullmatch(r"[0-9a-f]{40}", str(receipt.get("commit", ""))) is not None
            and re.fullmatch(r"[1-9][0-9]*", str(receipt.get("run_id", ""))) is not None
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


def await_main_build(commit):
    """Give a concurrent main push time to publish the artifacts for this exact commit."""
    endpoint = (f"repos/{REPOSITORY}/actions/workflows/mullvad-ping.yml/runs"
                f"?branch=main&event=push&head_sha={commit}&per_page=10")
    discovery = time.monotonic() + 12
    deadline = time.monotonic() + 240
    waiting = False
    while True:
        try:
            runs = [run for run in api(endpoint)["workflow_runs"] if run.get("head_sha") == commit
                    and run.get("head_branch") == "main" and run.get("event") == "push"]
        except (subprocess.CalledProcessError, ValueError, KeyError) as error:
            print(f"Could not check the concurrent main build: {error}")
            return None
        for run in runs:
            if trusted_run(run):
                return run
        pending = any(run.get("status") != "completed" for run in runs)
        if pending and not waiting:
            print(f"Waiting for the main build of {commit[:12]} to finish before planning the tag.", flush=True)
            waiting = True
        now = time.monotonic()
        if now >= deadline or (not pending and (runs or waiting or now >= discovery)):
            return None
        time.sleep(min(10 if pending else 3, deadline - now))


def candidate_inventories(main_build=None):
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
            if (trusted_run(run) and inventory.get("schema") == SCHEMA
                    and inventory.get("commit") == run["head_sha"]):
                yield inventory, {"kind": "release", "assets": assets, "tag": release["tag_name"]}
    except (subprocess.CalledProcessError, ValueError, KeyError) as error:
        print(f"No compatible persistent release inventory: {error}")
    try:
        runs = api(f"{prefix}/actions/workflows/mullvad-ping.yml/runs?status=success&per_page=15")["workflow_runs"]
    except (subprocess.CalledProcessError, ValueError, KeyError) as error:
        print(f"No available workflow inventory: {error}")
        runs = []
    if main_build:
        runs = [main_build, *(run for run in runs if run["id"] != main_build["id"])]
    for run in runs:
        if not trusted_run(run):
            continue
        try:
            artifacts = api(f"{prefix}/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
            available = {artifact["name"]: artifact for artifact in artifacts if not artifact["expired"]}
            inventory_asset = available.get("component-inventory")
            if not inventory_asset:
                continue
            members = archive_members(api(f"{prefix}/actions/artifacts/{inventory_asset['id']}/zip", binary=True))
            inventory = json.loads(members["exitflow-components.json"])
            if (inventory.get("schema") == SCHEMA and str(inventory["run_id"]) == str(run["id"])
                    and inventory.get("commit") == run["head_sha"]):
                yield inventory, {"kind": "run", "run_id": run["id"], "artifacts": available}
        except (subprocess.CalledProcessError, ValueError, KeyError, zipfile.BadZipFile) as error:
            print(f"Ignoring unavailable inventory from run {run['id']}: {error}")


def payload_location(component, receipt, source):
    if source["kind"] == "release":
        asset = source["assets"].get(f"exitflow-component-{component}.tar.gz")
        if asset and asset.get("digest") == "sha256:" + receipt["payload"]["sha256"]:
            return asset
        return None
    return source["artifacts"].get(f"component-{component}") or source["artifacts"].get("component-reused")


def fetch_payload(component, receipt, source):
    asset = payload_location(component, receipt, source)
    if not asset:
        raise ValueError("Missing, incompatible or expired component archive")
    if source["kind"] == "release":
        data = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream", asset["url"]])
    else:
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
    if version == "0.0.0" and not args.release:
        try:
            latest = api(f"repos/{REPOSITORY}/releases/latest")["tag_name"]
            major, minor, patch = map(int, latest.removeprefix("v").split("."))
            version = f"{major}.{minor}.{patch + 1}"
        except (subprocess.CalledProcessError, ValueError, KeyError):
            version = "0.0.1"
    # Production always reconciles every component. Diffs only scope development CI.
    development = os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
    complete = not development or args.release or args.full
    base = args.base
    unknown = not base or set(base) == {"0"}
    try:
        changed = subprocess.check_output(["git", "diff", "--name-only", base, "HEAD"], text=True).splitlines() if not unknown else []
    except subprocess.CalledProcessError:
        unknown, changed = True, []
    classification = classify(changed, tracked_files(ROOT), full=args.full or (development and unknown))
    quick = getattr(args, "quick", False) and not (args.release or args.full)
    selected = selected_components(classification, complete)
    if quick:
        selected -= ASSEMBLIES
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
    validation = pipeline_validation()
    skipped = set()
    frontend_validation = dashboard_validation()
    current_version = tuple(map(int, version.split(".")))
    if not args.full and not args.cold and selected and os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        main_build = None
        if args.release and os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF", "").startswith("refs/tags/"):
            main_build = await_main_build(result["commit"])
        for inventory, source in candidate_inventories(main_build):
            validated_pipeline |= (inventory.get("validation") == validation
                                   and (quick or inventory.get("commit") == result["commit"]
                                        or set(inventory.get("components", {})) == set(BUILD_COMPONENTS)))
            for component in selected:
                entry = result["components"][component]
                receipt = inventory.get("components", {}).get(component, {})
                if component in skipped or not entry["build"] or not valid_receipt(receipt, component, entry["identity"]):
                    continue
                if tuple(map(int, receipt["version"].split("."))) > current_version:
                    continue
                # A speculative older version may already have shipped with different bytes.
                if (args.release and component.startswith("agent-") and source["kind"] == "run"
                        and receipt["version"] != version):
                    continue
                try:
                    # Routine CI has no consumer for an unchanged binary. The tagged
                    # workflow downloads and verifies its bytes before assembling it.
                    if quick and (component != "dashboard" or receipt.get("validation") == frontend_validation):
                        if payload_location(component, receipt, source):
                            skipped.add(component)
                        continue
                    # Verify the bytes before deciding to skip a build runner.
                    data = fetch_payload(component, receipt, source)
                except (subprocess.CalledProcessError, ValueError, KeyError, zipfile.BadZipFile) as error:
                    print(f"Rebuild {component}: {error}")
                    continue
                folder = Path("components") / component
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "payload.tar.gz").write_bytes(data)
                write_json(folder / "receipt.json", receipt)
                entry.update(build=False, version=receipt["version"], reused=receipt)
            if all(component in skipped or not entry["build"] for component, entry in result["components"].items()):
                break
    for component in skipped:
        del result["components"][component]
    selected -= skipped
    # Always replace this artifact on rerun, including when nothing was reused.
    write_json("components/reuse-plan.json", {"commit": result["commit"]})
    write_json(".ci/plan.json", result)
    values = {component.replace("-", "_"): component in selected and result["components"][component]["build"] for component in BUILD_COMPONENTS}
    values["dashboard_build"] = values["dashboard"]
    dashboard_receipt = Path("components/dashboard/receipt.json")
    validate_frontend = values["dashboard_build"] or ("dashboard" in selected and ((complete or classification["frontend_tests"]) and (not dashboard_receipt.is_file()
        or read_json(dashboard_receipt).get("validation") != frontend_validation)))
    if validate_frontend and not values["dashboard"] and dashboard_receipt.is_file():
        shutil.move("components/dashboard", ".ci/revalidate-dashboard")
        values["dashboard"] = True
    agent_test_changes = any(Path(name).name.startswith(("test_agent", "test_server_agent", "test_terminal"))
                             for name in changed if name.startswith("tests/"))
    values["agent_test_only"] = agent_test_changes and not (values["agent_amd64"] or values["agent_arm64"])
    values["backend_tests"] = values["backend_linux"] or values["backend_windows"] or (
        complete and not quick and not validated_pipeline
    ) or any(Path(name).name.startswith(("test_sstp_proxy", "test_desktop_update", "test_update_manifest"))
             for name in changed if name.startswith("tests/"))
    python_required = values["agent_test_only"] or values["backend_tests"]

    values.update(pipeline=(complete or classification["pipeline"]) and not validated_pipeline, python=python_required,
                  frontend_tests=validate_frontend, any_components=bool(selected),
                  desktop=any(values[name] for name in ("backend_linux", "backend_windows", "desktop_windows", "installer_linux", "installer_windows")),
                  agent_version=version)
    for family in ("ping", "agent"):
        rows = []
        for component, target_inputs in TARGETS.items():
            if component.startswith(family + "-") and values[component.replace("-", "_")]:
                row = {"component": component, **target_inputs}
                if family == "ping":
                    row["asset"] = ASSETS[component]
                rows.append(row)
        values[family + "_matrix"] = json.dumps({"include": rows})
    values["ping"] = values["ping_linux"] or values["ping_windows"]
    values["agent"] = values["agent_amd64"] or values["agent_arm64"]
    emit(values)
    summary = "| Component | Action | Identity | Component version |\n| --- | --- | --- | --- |\n"
    for component, entry in sorted(result["components"].items()):
        summary += f"| {component} | {'build' if entry['build'] else 'reuse validated artifact'} | {entry['identity'][:16]} | {entry['version']} |\n"
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
        if skipped:
            handle.write("Verified receipts with available archives, no build needed: "
                         + ", ".join(sorted(skipped)) + ".\n\n")
        if selected:
            handle.write(summary)
        elif not skipped:
            handle.write("No application build inputs changed.\n")


def seal(component, payload):
    plan_data = read_json(".ci/plan.json")
    entry = plan_data["components"][component]
    folder = Path("components") / component
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / "payload.tar.gz"
    if component == "dashboard" and not entry["build"]:
        receipt = read_json(folder / "receipt.json")
        if receipt != entry["reused"]:
            raise ValueError("Dashboard revalidation must preserve the verified build receipt")
        verify_payload(receipt, archive.read_bytes())
        write_json(folder / "receipt.json", {**receipt, "validation": dashboard_validation()})
        return
    with tarfile.open(archive, "w:gz", dereference=False) as bundle:
        for path in sorted(Path(payload).iterdir()):
            bundle.add(path, arcname=path.name)
    data = archive.read_bytes()
    receipt = {"schema": SCHEMA, "component": component, "identity": entry["identity"],
               "target": target(component), "version": entry["version"], "validated": True, "status": "success",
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
        if "reused" in entry:
            expected = entry["reused"]
            actual = receipt
            if component == "dashboard":
                expected = {key: value for key, value in expected.items() if key != "validation"}
                actual = {key: value for key, value in actual.items() if key != "validation"}
            if actual != expected:
                raise ValueError(f"Reused component receipt changed: {component}")
        elif (receipt["commit"] != plan_data["commit"] or str(receipt["run_id"]) != os.environ["GITHUB_RUN_ID"]
              or receipt["version"] != entry["version"]):
            raise ValueError(f"Built component does not belong to this plan: {component}")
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


def verify_release_tag(tag, commit):
    ref = f"refs/tags/{tag}"
    peeled = ref + "^{}"
    lines = subprocess.check_output(["git", "ls-remote", "origin", ref, peeled], text=True)
    refs = {name: object_id for object_id, name in (line.split() for line in lines.splitlines())}
    if refs.get(peeled, refs.get(ref)) != commit:
        raise ValueError(f"Release tag {tag} no longer resolves to the validated commit")


def publish():
    plan_data = read_json(".ci/plan.json")
    version = plan_data["version"]
    tag = "v" + version
    verify_release_tag(tag, plan_data["commit"])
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
    if set(assets) != {Path(path).name for path in files}:
        raise ValueError("Draft release contains an unexpected or missing asset")
    for path in files:
        file = Path(path)
        data = file.read_bytes()
        asset = assets.get(file.name, {})
        if asset.get("size") != len(data) or asset.get("digest") != "sha256:" + sha(data):
            raise ValueError(f"Published asset verification failed: {file.name}")
    verify_release_tag(tag, plan_data["commit"])
    # Delegate latest selection to GitHub's release ordering. Concurrent tags can finish out of order.
    subprocess.check_call(["gh", "api", "--method", "PATCH", f"repos/{REPOSITORY}/releases/{release['id']}",
                           "-F", "draft=false", "-f", "make_latest=legacy"])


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
    parser.add_argument("--quick", action="store_true")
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
