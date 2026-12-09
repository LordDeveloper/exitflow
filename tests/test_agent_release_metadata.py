import copy
import json
import unittest
from unittest.mock import Mock

from agent.release_metadata import agent_release_version


class AgentReleaseMetadataTests(unittest.TestCase):
    def setUp(self):
        self.release = {"tag_name": "v2.0.21", "assets": [
            {"name": "exitflow-agent.json", "browser_download_url": "https://untrusted.invalid/metadata"},
            {"name": "exitflow-agent-SHA256SUMS"},
        ]}
        self.manifest = {"schema_version": 1, "agents": {
            "amd64": {"version": "2.0.21", "size": 100, "sha256": "a" * 64},
            "arm64": {"version": "2.0.21", "size": 200, "sha256": "b" * 64},
        }}

    def resolve(self, manifest=None, machine="x86_64"):
        reader = Mock(return_value=json.dumps(self.manifest if manifest is None else manifest).encode())
        return agent_release_version(self.release, machine, reader)

    def test_transition_version_matches_legacy_tag_and_fixed_url(self):
        reader = Mock(return_value=json.dumps(self.manifest).encode())
        result = agent_release_version(self.release, "x86_64", reader)
        self.assertEqual(result, "2.0.21")
        self.assertEqual(result, self.release["tag_name"][1:])
        reader.assert_called_once_with(
            "https://github.com/LordDeveloper/exitflow/releases/download/v2.0.21/exitflow-agent.json",
            64 * 1024,
        )

    def test_legacy_release_does_not_fetch_metadata(self):
        for assets in ([], [{"name": "exitflow-agent-SHA256SUMS"}]):
            with self.subTest(assets=assets):
                self.release["assets"] = assets
                reader = Mock(side_effect=AssertionError("Unexpected metadata request"))
                self.assertEqual(agent_release_version(self.release, "x86_64", reader), "2.0.21")
                reader.assert_not_called()
        del self.release["assets"]
        self.assertEqual(agent_release_version(self.release, "x86_64", reader), "2.0.21")

    def test_future_release_can_keep_component_version(self):
        self.release["tag_name"] = "v2.0.30"
        self.assertEqual(self.resolve(), "2.0.21")
        self.manifest["agents"]["amd64"]["version"] = "2.0.22"
        self.assertEqual(self.resolve(), "2.0.22")

    def test_machine_selects_component_version(self):
        self.manifest["agents"]["arm64"]["version"] = "2.0.20"
        for machine, expected in (("x86_64", "2.0.21"), ("aarch64", "2.0.20"), ("arm64", "2.0.20")):
            with self.subTest(machine=machine):
                self.assertEqual(self.resolve(machine=machine), expected)
        with self.assertRaises(ValueError):
            self.resolve(machine="ppc64le")

    def test_versions_are_compared_numerically(self):
        self.manifest["agents"]["amd64"]["version"] = "2.0.9"
        self.assertEqual(self.resolve(), "2.0.9")
        self.manifest["agents"]["amd64"]["version"] = "2.0.100"
        with self.assertRaises(ValueError):
            self.resolve()

    def test_invalid_tags_are_rejected_before_fetch(self):
        for tag in (None, 21, "2.0.21", "v02.0.21", "v2.0.021", "v2.0.21/../other",
                    "v2.0.21?download=1", "v2.0.21\n", "v2.0.21-rc1", "v\u0662.0.21"):
            with self.subTest(tag=tag):
                self.release["tag_name"] = tag
                reader = Mock()
                with self.assertRaises(ValueError):
                    agent_release_version(self.release, "x86_64", reader)
                reader.assert_not_called()

    def test_invalid_asset_lists_fail_closed(self):
        for assets in (None, {}, "exitflow-agent.json", [None], [{}], [{"name": None}],
                       [{"name": "exitflow-agent.json"}] * 2):
            with self.subTest(assets=assets):
                self.release["assets"] = assets
                reader = Mock()
                with self.assertRaises(ValueError):
                    agent_release_version(self.release, "x86_64", reader)
                reader.assert_not_called()

    def test_advertised_unavailable_metadata_never_falls_back(self):
        for error in (OSError("Unavailable"), TimeoutError("Timeout"), ValueError("HTTP 404")):
            with self.subTest(error=error):
                reader = Mock(side_effect=error)
                with self.assertRaises(ValueError):
                    agent_release_version(self.release, "x86_64", reader)
                reader.assert_called_once()

    def test_invalid_json_and_oversized_metadata_fail_closed(self):
        for data in (b"{", b"\xff", b"[]", b"null", b"{}" + b" " * (64 * 1024),
                     b"[" * 2000 + b"]" * 2000,
                     b'{"schema_version":1,"schema_version":1,"agents":{}}',
                     json.dumps(self.manifest).replace('"size": 100', '"size": 100, "size": 101').encode(),
                     json.dumps(self.manifest), None):
            with self.subTest(data=repr(data)[:80]):
                with self.assertRaises(ValueError):
                    agent_release_version(self.release, "x86_64", Mock(return_value=data))

    def test_metadata_at_size_limit_is_accepted(self):
        data = json.dumps(self.manifest).encode()
        data += b" " * (64 * 1024 - len(data))
        self.assertEqual(agent_release_version(self.release, "x86_64", Mock(return_value=data)), "2.0.21")

    def test_schema_and_architecture_entries_are_required(self):
        for field, value in (("schema_version", None), ("schema_version", True),
                             ("schema_version", 1.0), ("schema_version", 2),
                             ("agents", None), ("agents", []), ("agents", {})):
            with self.subTest(field=field, value=value):
                manifest = copy.deepcopy(self.manifest)
                manifest[field] = value
                with self.assertRaises(ValueError):
                    self.resolve(manifest)
        for architecture in ("amd64", "arm64"):
            manifest = copy.deepcopy(self.manifest)
            del manifest["agents"][architecture]
            with self.subTest(missing=architecture), self.assertRaises(ValueError):
                self.resolve(manifest)

    def test_invalid_component_fields_fail_closed_for_either_architecture(self):
        invalid = {
            "version": [None, 21, "v2.0.21", "02.0.21", "2.0.021", "2.0.22", "3.0.0",
                        "2.0.21\n", "2.0.21-rc1", "2.0", "\u0662.0.21"],
            "size": [None, True, 1.0, "100", 0, -1, 64 * 1024 * 1024 + 1],
            "sha256": [None, 64, "a" * 63, "a" * 65, "g" * 64, "A" * 64, "a" * 64 + "\n"],
        }
        for architecture in ("amd64", "arm64"):
            for field, values in invalid.items():
                for value in values:
                    with self.subTest(architecture=architecture, field=field, value=value):
                        manifest = copy.deepcopy(self.manifest)
                        manifest["agents"][architecture][field] = value
                        with self.assertRaises(ValueError):
                            self.resolve(manifest)


if __name__ == "__main__":
    unittest.main()
