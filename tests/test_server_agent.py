import json
import asyncio
import hashlib
import ssl
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.platform == "linux":
    from agent import exitflow_agent as agent
from agent.http_service import AgentHTTP
from src import agent_registry, agent_transport, storage


@unittest.skipUnless(sys.platform == "linux", "Linux server agent")
class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.enterContext(patch.object(agent, "ROOT", self.root))
        (self.root / "installed").touch()
        self.addresses = [
            {"address": "203.0.113.8", "interface": "eth0"},
            {"address": "203.0.113.9", "interface": "eth0"},
        ]
        self.enterContext(patch.object(agent, "inventory", return_value=self.addresses))

    def test_install_upgrade_changes_command_in_both_units(self):
        old = self.root / "exitflow-agent"
        old.write_bytes(b"old")
        source = self.root / "download"
        source.write_bytes(b"new")
        new = self.root / "exitflow"
        units = self.root / "units"
        units.mkdir()
        (units / "exitflow-agent.service").write_text(f"[Service]\nExecStart={old} serve\n")
        original_is_dir = Path.is_dir
        original_write = agent.write

        def write(path, content, mode=0o600):
            if path.parent == Path("/etc/sysctl.d"):
                path = self.root / path.name
            original_write(path, content, mode)

        config = {"PUBLIC_HOST": "agent.example", "BIND": "0.0.0.0", "PORT": "8443",
                  "USER": "tester", "PASSWORD": "secure-password", "PSK": "psk-123456"}
        self.enterContext(patch.object(agent, "BINARY", new))
        self.enterContext(patch.object(agent, "LEGACY_BINARY", old))
        self.enterContext(patch.object(agent, "SYSTEMD_DIR", units))
        self.enterContext(patch.object(agent.sys, "frozen", True, create=True))
        self.enterContext(patch.object(agent.sys, "executable", str(source)))
        self.enterContext(patch.object(Path, "is_dir",
                               lambda path: path == Path("/run/systemd/system") or original_is_dir(path)))
        self.enterContext(patch.object(agent, "migrate_configuration"))
        self.enterContext(patch.object(agent, "write", side_effect=write))
        self.enterContext(patch.object(agent, "load_config", return_value=config))
        self.enterContext(patch.object(agent, "public_host", return_value=config["PUBLIC_HOST"]))
        self.enterContext(patch.object(agent, "print_link"))
        result = subprocess.CompletedProcess([], 0, "")
        with patch.object(agent, "command", return_value=result) as mocked:
            agent.wizard(wireguard_only=True)
        self.assertEqual(new.read_bytes(), b"new")
        self.assertTrue(new.stat().st_mode & 0o111)
        self.assertFalse(old.exists())
        self.assertIn(f"ExecStart={new} serve", (units / "exitflow-agent.service").read_text())
        self.assertIn(f"ExecStopPost={new} http-down", (units / "exitflow-agent.service").read_text())
        self.assertIn(f"ExecStart={new} up %i", (units / "exitflow-exit@.service").read_text())
        self.assertIn(f"ExecStopPost={new} down %i", (units / "exitflow-exit@.service").read_text())
        mocked.assert_any_call("systemctl", "restart", "exitflow-agent.service")

    def test_invocation_without_subcommand_opens_menu(self):
        with patch.object(agent.sys, "argv", ["exitflow"]), patch.object(agent, "require_root"), \
                patch.object(agent, "tui") as tui, patch.object(agent, "wizard") as wizard:
            self.assertEqual(agent.main(), 0)
        tui.assert_called_once_with()
        wizard.assert_not_called()

    def test_update_verifies_download_and_rolls_back_if_service_fails(self):
        binary = self.root / "exitflow"
        original, candidate = b"previous binary", b"new binary"
        binary.write_bytes(original)
        binary.chmod(0o755)
        self.enterContext(patch.object(agent, "BINARY", binary))
        self.enterContext(patch.object(agent.sys, "executable", str(binary)))
        self.enterContext(patch.object(agent, "agent_version", return_value="1.2.40"))
        self.enterContext(patch.object(agent.platform, "machine", return_value="x86_64"))
        manifest = b'{"tag_name":"v1.2.41"}'
        checksum = (hashlib.sha256(candidate).hexdigest() + "  exitflow-agent-linux-amd64\n").encode()
        with patch.object(agent, "read_url", side_effect=[manifest, checksum, b"tampered"]), \
                patch.object(agent, "command") as command:
            with self.assertRaisesRegex(agent.AgentError, "verify"):
                agent.update_binary()
            command.assert_not_called()
        self.assertEqual(binary.read_bytes(), original)

        new_version = subprocess.CompletedProcess([], 0, "1.2.41\n")
        old_version = subprocess.CompletedProcess([], 0, "1.2.40\n")
        service_call = ("systemctl", "restart", "exitflow-agent.service")
        with patch.object(agent, "read_url", side_effect=[manifest, checksum, candidate]), \
                patch.object(agent, "command", side_effect=[new_version, old_version, agent.AgentError("restart"),
                                                             subprocess.CompletedProcess([], 0, "")]) as command:
            with self.assertRaisesRegex(agent.AgentError, "restored"):
                agent.update_binary()
            self.assertEqual([call.args for call in command.call_args_list[-2:]], [service_call, service_call])
        self.assertEqual(binary.read_bytes(), original)

        with patch.object(agent, "read_url", side_effect=[manifest, checksum, candidate]), \
                patch.object(agent, "command", side_effect=[new_version, old_version, subprocess.CompletedProcess([], 0, "")]):
            self.assertTrue(agent.update_binary())
        self.assertEqual(binary.read_bytes(), candidate)
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)

    def test_old_peer_metadata_migrates_once_to_sqlite(self):
        node = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8", "label": "Old"}
        folder = agent.node_dir(node)
        folder.mkdir(parents=True)
        (folder / "node.json").write_text(json.dumps(node))
        self.assertEqual(agent.nodes(), [node])
        self.assertTrue((self.root / "agent.sqlite3").is_file())
        edited = {**node, "label": "Renamed"}
        agent.save_node(edited)
        self.assertEqual(agent.read_node(node["id"]), edited)
        agent.delete_node(node["id"])
        self.assertEqual(agent.nodes(), [])

    def test_wizard_port_is_saved_and_restart_loads_an_edited_port(self):
        units = self.root / "units"
        units.mkdir()
        (self.root / "https.pem").touch()
        (self.root / "https.key").touch()
        with patch.object(agent, "SYSTEMD_DIR", units), patch.dict(agent.os.environ, {}, clear=True), \
                patch.object(agent, "public_host", return_value="agent.example"), \
                patch.object(agent, "random_management_port", wraps=agent.random_management_port) as random_port:
            initial = agent.configure_http()
            self.assertTrue(1024 <= int(initial["PORT"]) <= 65535)
            self.assertEqual(agent.configure_http()["PORT"], initial["PORT"])
            random_port.assert_called_once_with()
        env = self.root / ".env"
        env.write_text(env.read_text().replace("EXITFLOW_PORT=" + initial["PORT"], 'EXITFLOW_PORT="9443"'))
        with patch.object(agent, "command") as command, patch.object(agent, "print_link") as print_link:
            agent.restart_http()
        command.assert_called_once_with("systemctl", "restart", "exitflow-agent.service")
        print_link.assert_called_once_with()
        self.assertEqual(agent.load_config()["PORT"], "9443")

    def test_multiple_ipv4s_get_independent_peers_and_source_nat(self):
        def host_command(*args, **kwargs):
            if args[:4] == ("ip", "-j", "-4", "route") and args[4] == "get":
                return subprocess.CompletedProcess(args, 0, '[{"dev":"eth0","gateway":"203.0.113.1"}]')
            if args[:4] == ("ip", "-j", "-4", "route"):
                return subprocess.CompletedProcess(args, 0, '[{"dst":"10.245.0.0/30"}]')
            if args[:2] == ("wg", "genkey"):
                return subprocess.CompletedProcess(args, 0, "private-key-material\n")
            if args[:2] in (("wg", "genpsk"), ("wg", "pubkey")):
                return subprocess.CompletedProcess(args, 0, "key-material\n")
            if args[0] == "iptables" and "-C" in args:
                return subprocess.CompletedProcess(args, 1, "")
            return subprocess.CompletedProcess(args, 0, "")

        with patch.object(agent, "command", side_effect=host_command) as mocked:
            first = agent.operate({"action": "create", "protocol": "wireguard",
                                   "label": "First", "port": 51820, **self.addresses[0]})
            second = agent.operate({"action": "create", "protocol": "wireguard",
                                    "label": "Second", "port": 51821, **self.addresses[1]})
            self.assertNotEqual(first["id"], second["id"])
            self.assertNotEqual(first["pool"], second["pool"])
            self.assertEqual(first["pool"], "10.245.0.4/30")
            self.assertNotIn("private-key-material", json.dumps(agent.operate({"action": "list"})))
            for node in [first, second]:
                agent.firewall(node, True)
                client = agent.operate({"action": "export", "id": node["id"]})
                self.assertIn(f"Endpoint = {node['address']}:{node['port']}", client["config"])
                self.assertEqual((agent.node_dir(node) / "client.conf").stat().st_mode & 0o777, 0o600)
            nat = [call.args for call in mocked.call_args_list if "-I" in call.args and "SNAT" in call.args]
            self.assertEqual([args[-1] for args in nat], ["203.0.113.8", "203.0.113.9"])
            with self.assertRaises(agent.AgentError):
                agent.operate({"action": "create", "protocol": "wireguard",
                               "label": "Duplicate", "port": 51820, **self.addresses[1]})

    def test_list_allocates_one_slot_per_protocol_and_address(self):
        existing = [
            {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8"},
            {"id": "ef00000002", "protocol": "wireguard", "address": "203.0.113.9"},
            {"id": "ef00000003", "protocol": "sstp", "address": "203.0.113.8"},
        ]
        with patch.object(agent, "nodes", return_value=existing), patch.object(agent, "public", side_effect=lambda node: node), \
                patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")):
            slots = agent.operate({"action": "list"})["slots"]
        self.assertEqual(len(slots), 4)
        self.assertEqual([slot for slot in slots if slot["peer_id"] is None], [{
            "protocol": "sstp", "address": "203.0.113.9", "uplinks": ["eth0"],
            "peer_id": None, "available": True,
        }])

    def test_edit_wireguard_endpoint_keeps_keys_and_rolls_back(self):
        node = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8",
                "endpoint": "203.0.113.8", "port": 51820, "label": "Old"}
        directory = agent.node_dir(node)
        directory.mkdir(parents=True)
        client = directory / "client.conf"
        server = directory / (node["id"] + ".conf")
        original = "PrivateKey = example-client-key\nEndpoint = 203.0.113.8:51820\n"
        client.write_text(original)
        server.write_text("PrivateKey = example-server-key\nListenPort = 51820\n")
        (directory / "node.json").write_text(json.dumps(node))
        data = {"action": "update", "id": node["id"], "port": 51900, "endpoint": "203.0.113.9"}
        good = subprocess.CompletedProcess([], 0, "")
        with patch.object(agent, "service", side_effect=[good, good, agent.AgentError("start"), good]):
            with self.assertRaisesRegex(agent.AgentError, "restored"):
                agent.operate(data)
        self.assertEqual(client.read_text(), original)
        self.assertEqual(agent.read_node(node["id"]), node)
        with patch.object(agent, "service", return_value=good):
            updated = agent.operate(data)
        self.assertEqual(updated["port"], 51900)
        self.assertIn("Endpoint = 203.0.113.9:51900", client.read_text())
        self.assertIn("example-client-key", client.read_text())
        self.assertIn("example-server-key", server.read_text())

    def test_policy_does_not_replace_existing_table(self):
        node = {"table": 11000, "remote": "10.245.0.2", "gateway": "203.0.113.1", "interface": "eth0"}
        with patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "existing")) as mocked:
            with self.assertRaisesRegex(agent.AgentError, "already in use"):
                agent.policy(node, True)
            self.assertTrue(all("show" in call.args for call in mocked.call_args_list))

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_generated_sstp_certificate_and_secrets(self):
        node = {"id": "efabcd0123", "address": "203.0.113.8", "endpoint": "203.0.113.8",
                "port": 443, "local": "10.245.0.1", "remote": "10.245.0.2"}
        directory = agent.node_dir(node)
        directory.mkdir(parents=True)
        agent.configure_sstp(node, {})
        settings = (directory / "sstp.conf").read_text()
        self.assertIn("bind=203.0.113.8", settings)
        self.assertIn("ifname=efabcd0123%d", settings)
        self.assertIn("auth_mschap_v2", settings)
        self.assertIn("[client-ip-range]\ndisable", settings)
        self.assertNotIn("Private Key", (directory / "ca.pem").read_text())
        self.assertFalse((directory / "ca.key").exists())
        self.assertEqual((directory / "chap-secrets").stat().st_mode & 0o777, 0o600)
        profile = json.loads((directory / "client.json").read_text())
        self.assertEqual(profile["user"], node["id"])
        self.assertNotIn(profile["password"], settings)


class AgentTransportTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    async def test_real_https_requires_auth_and_checks_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            cert, key = Path(temp) / "cert.pem", Path(temp) / "key.pem"
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=agent-test", "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            config = {"USER": "tester", "PASSWORD": "secure-password", "PSK": "psk-123456"}
            calls = []
            def operation(request):
                calls.append(request)
                if request["action"] == "list":
                    return {"interfaces": [{"address": "203.0.113.8", "interface": "eth0"}], "exits": []}
                return {"id": "ef00000001"}
            handler = AgentHTTP(config, operation, ValueError)
            server = await asyncio.start_server(handler.serve, "127.0.0.1", 0, ssl=ctx, limit=8192)
            async with server:
                port = server.sockets[0].getsockname()[1]
                prefix = f"exitflow://tester:secure-password@127.0.0.1:{port}?psk="
                req = {"action": "list"}

                async def run(psk, fingerprint=pin):
                    return await asyncio.to_thread(agent_transport.dispatch,
                                                   {"link": prefix + psk + "&pin=" + fingerprint, "request": req})
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "certificate differs"):
                    await run(config["PSK"], "0" * 64)
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "authentication failed"):
                    await run("wrong-password")
                self.assertEqual(calls, [])
                self.assertEqual((await run(config["PSK"]))["interfaces"], [{"address": "203.0.113.8", "interface": "eth0"}])
                self.assertEqual(calls, [req])
                for operation in [
                    {"action": "create", "address": "203.0.113.8"},
                    {"action": "get", "id": "ef00000001"},
                    {"action": "update", "id": "ef00000001", "label": "new"},
                    {"action": "restart", "id": "ef00000001"},
                    {"action": "export", "id": "ef00000001"},
                    {"action": "remove", "id": "ef00000001"},
                ]:
                    req = operation
                    self.assertEqual(await run(config["PSK"]), {"id": "ef00000001"})
                    self.assertEqual(calls[-1], operation)

    async def test_registry_persists_without_returning_secrets(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(storage, "DB_PATH", Path(temp) / "exitflow.sqlite"):
            storage.initialize_database()
            link = "exitflow://tester:secret-password@agent.example:8443?psk=test-secret"
            with patch.object(agent_transport, "dispatch", return_value={"exits": []}) as agent_call:
                registered = agent_registry.dispatch("POST", {"action": "register", "label": "node", "link": link})
                result = agent_registry.dispatch("GET", {})
                self.assertEqual(result["servers"], [{"id": registered["id"], "label": "node",
                                                     "host": "agent.example", "port": 8443}])
                agent_registry.dispatch("POST", {"action": "request", "id": registered["id"],
                                                 "request": {"action": "list"}})
                self.assertEqual(agent_call.call_args.args[0]["link"], link)
                agent_registry.dispatch("POST", {"action": "forget", "id": registered["id"]})
                self.assertEqual(agent_registry.dispatch("GET", {}), {"servers": []})

    def test_dashboard_can_still_read_an_older_agent(self):
        def response(status, content):
            from unittest.mock import Mock
            return Mock(status=status, read=Mock(return_value=json.dumps(content).encode()))
        link = "exitflow://tester:secret-password@agent.example:8443?psk=test-secret"
        with patch.object(agent_transport.http.client, "HTTPSConnection") as https:
            connection = https.return_value
            connection.getresponse.side_effect = [
                response(400, {"error": "Invalid request."}),
                response(200, {"result": {"interfaces": [], "exits": []}}),
            ]
            self.assertEqual(agent_transport.dispatch({"link": link, "request": {"action": "list"}}),
                             {"interfaces": [], "exits": []})
            self.assertEqual([call.args for call in connection.request.call_args_list],
                             [("GET", "/api/interfaces"), ("POST", "/v1/exits")])

    def test_enrollment_accepts_wrapped_links_and_custom_dotenv_values(self):
        # The link may be copied from a wrapped terminal, and the fingerprint from OpenSSL.
        pin = "%3A".join(["AB"] * 32)
        link = "exitflow://ops%40example:p%23%25@agent.example:8740/?psk=a+%2B\n&pin=SHA256%20Fingerprint%3D" + pin
        self.assertEqual(agent_transport.parse_link(link),
                         ("agent.example", 8740, "ops@example", "p#%", "a++", "ab" * 32))
        for query in ("psk=abc&pin=", "psk=abc&pin=xyz", "psk=abc%0D%0A"):
            with self.assertRaises(ValueError):
                agent_transport.parse_link("exitflow://tester:pass@agent.example:9443?" + query)

    def test_invalid_urls_are_rejected(self):
        for link in [
            "http://tester:some-password@node.example:8443?psk=test-secret",
            "exitflow://tester:some-password@node.example:8443?psk=test-secret&psk=duplicate",
            "exitflow://tester:some-password@node.example:8443/api?psk=test-secret",
        ]:
            with self.subTest(link=link), self.assertRaises(ValueError):
                agent_transport.parse_link(link)


if __name__ == "__main__":
    unittest.main()
