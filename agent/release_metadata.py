"""Resolve independently versioned agent binaries from GitHub release metadata."""

import json
import re


MANIFEST = "exitflow-agent.json"
MAX_METADATA = 64 * 1024
RELEASES = "https://github.com/LordDeveloper/exitflow/releases/download"


def _version(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value, re.ASCII
    ):
        raise ValueError("Invalid canonical agent version.")
    return tuple(map(int, value.split(".")))


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate agent metadata field.")
        result[key] = value
    return result


def agent_release_version(release, machine, read_url):
    """Return a component version, falling back only when no manifest is advertised."""
    if not isinstance(release, dict):
        raise ValueError("Invalid release metadata.")
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        raise ValueError("Invalid release tag.")
    release_version = _version(tag[1:])
    assets = release.get("assets", [])
    if not isinstance(assets, list) or any(
        not isinstance(asset, dict) or not isinstance(asset.get("name"), str) for asset in assets
    ):
        raise ValueError("Invalid release assets.")
    advertised = [asset for asset in assets if asset["name"] == MANIFEST]
    if not advertised:
        return tag[1:]
    if len(advertised) != 1:
        raise ValueError("Duplicate agent metadata asset.")
    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if arch is None:
        raise ValueError("Unsupported agent architecture.")
    try:
        data = read_url(f"{RELEASES}/{tag}/{MANIFEST}", MAX_METADATA)
        if not isinstance(data, bytes) or len(data) > MAX_METADATA:
            raise ValueError("Invalid or oversized agent metadata.")
        manifest = json.loads(data, object_pairs_hook=_unique_fields)
    except (OSError, UnicodeError, RecursionError) as error:
        raise ValueError("Could not read agent metadata.") from error
    if (not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 1):
        raise ValueError("Unsupported agent metadata schema.")
    agents = manifest.get("agents")
    if not isinstance(agents, dict):
        raise ValueError("Invalid agent metadata entries.")
    for architecture in ("amd64", "arm64"):
        entry = agents.get(architecture)
        if not isinstance(entry, dict):
            raise ValueError("Missing agent metadata entry.")
        if _version(entry.get("version")) > release_version:
            raise ValueError("Agent version exceeds the release version.")
        size, checksum = entry.get("size"), entry.get("sha256")
        if (type(size) is not int or not 0 < size <= 64 * 1024 * 1024
                or not isinstance(checksum, str) or not re.fullmatch(r"[a-f0-9]{64}", checksum)):
            raise ValueError("Invalid agent size or checksum.")
    return agents[arch]["version"]
