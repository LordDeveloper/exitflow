import hmac
from contextlib import nullcontext
import json
import re
import shutil
import sqlite3
from src import agent_registry, agent_transport, storage
import http.server
import socketserver
import ssl
import urllib.request
import urllib.error
from urllib.parse import urlsplit
import os

ASSET_ROOT = os.path.dirname(os.path.abspath(__file__))
START_PORT = 8080
HTML_CANDIDATES = [
    "index.html",
    "mullvad-mikrotik-dashboard-v3.html",
    "mullvad-mikrotik-dashboard-v2.html",
    "mullvad-mikrotik-dashboard.html",
]

# Absolute REST URLs (http://router/rest/...) are rewritten to this proxy.
# Scheme is kept as a path prefix so HTTPS routers are not downgraded.
# Legacy /proxy/<host>/rest/... still defaults to HTTP.
PROXY_INJECT_SCRIPT = """
<script>
(function() {
    const origFetch = window.fetch;
    window.fetch = function(resource, init) {
        if (typeof resource === 'string') {
            const m = resource.match(/^(https?):\\/\\/([^/?#]+)(\\/rest(?:\\/|\\?|#|$).*)$/i);
            if (m) {
                resource = window.location.origin + '/proxy/' + m[1].toLowerCase() + '/' + m[2] + m[3];
            }
        }
        return origFetch.call(this, resource, init);
    };
})();
</script>
"""

def filter_sstp_response(data):
    """Strip secrets even when RouterOS ignores a REST projection or echoes a write."""
    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()
                    if not any(term in key.lower() for term in ("password", "secret", "private-key"))}
        if isinstance(value, list):
            return [clean(item) for item in value]
        return value

    return json.dumps(clean(json.loads(data))).encode("utf-8")


SMART_DNS_IMAGE_BASE = "https://github.com/LordDeveloper/exitflow/releases/latest/download/"
SMART_DNS_IMAGE_NAMES = ("exitflow-smart-dns-amd64.tar", "exitflow-smart-dns-arm64.tar")


class AssetRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_smart_dns_asset(url):
    """Resolve GitHub's release redirects on the desktop, away from RouterOS fetch."""
    if url not in tuple(SMART_DNS_IMAGE_BASE + name for name in SMART_DNS_IMAGE_NAMES):
        raise ValueError("Invalid Smart DNS image URL")
    filename = url.rsplit("/", 1)[-1]
    opener = urllib.request.build_opener(AssetRedirect())
    for _ in range(3):
        try:
            with opener.open(urllib.request.Request(url, method="HEAD"), timeout=8):
                break
        except urllib.error.HTTPError as error:
            location = error.headers.get("Location", "")
            status = error.code
            error.close()
            if status not in (301, 302, 303, 307, 308) or not location:
                break
            parts = urlsplit(location)
            if parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443):
                break
            if parts.hostname == "release-assets.githubusercontent.com" and parts.path.startswith("/github-production-release-asset/"):
                return location
            version_path = r"/LordDeveloper/exitflow/releases/download/v\d+\.\d+\.\d+/" + re.escape(filename)
            if parts.hostname != "github.com" or not re.fullmatch(version_path, parts.path) or parts.query or parts.fragment:
                break
            url = location
    raise ValueError("GitHub did not return a Smart DNS release image download URL")


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

class ProxyHandler(http.server.BaseHTTPRequestHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        token = getattr(self.server, "desktop_token", None)
        if token is not None and not hmac.compare_digest(
            self.headers.get("X-Exitflow-Desktop", "").encode("utf-8"), token
        ):
            self.send_error(403)
            return False
        return True

    def log_message(self, format, *args):
        pass

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.end_headers()

    def asset_path(self, name):
        updater = getattr(self.server, "desktop_updater", None)
        if updater:
            return updater.asset(name)
        if name == "index.html":
            built_html = os.path.join(ASSET_ROOT, "web-dist", "index.html")
            if os.path.isfile(built_html):
                return built_html
        return os.path.join(ASSET_ROOT, name)

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            updater = getattr(self.server, "desktop_updater", None)
            # Capture the HTML and its version together so stale pages cannot confirm an update.
            with updater.lock if updater else nullcontext():
                candidates = (self.asset_path(name) for name in HTML_CANDIDATES)
                html_file = next((path for path in candidates if os.path.isfile(path)), None)
                if html_file:
                    with open(html_file, "rb") as handle:
                        content = handle.read().decode("utf-8")
                    script = PROXY_INJECT_SCRIPT
                    if updater:
                        page_version = json.dumps(updater.status()["dashboard_version"])
                        script += f"<script>window.exitflowDesktop = true;window.exitflowDesktopVersion = {page_version};</script>"
                    if "<head>" in content:
                        content = content.replace("<head>", "<head>" + script, 1)
                    else:
                        content = script + content
            if not html_file:
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                msg = "<h3>فایل HTML داشبورد پیدا نشد!</h3><p>فایل index.html را کنار server.py قرار دهید.</p>"
                self.wfile.write(msg.encode("utf-8"))
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content.encode("utf-8"))
        elif self.path == "/dashboard/desktop-update/installer":
            self.serve_desktop_installer()
        elif self.path.startswith("/dashboard/"):
            self.handle_dashboard("GET")
        elif self.path.startswith("/proxy/"):
            self.handle_proxy("GET")
        elif self.path.split("?", 1)[0].startswith("/fonts/"):
            self.serve_font()
        elif re.fullmatch(r"/flags/[a-z]{2}\.png", self.path):
            self.serve_asset("assets/flags", self.path.rsplit("/", 1)[1], "image/png")
        else:
            self.send_error(404)

    def serve_desktop_installer(self):
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if host not in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"} or (origin and origin != f"http://{host}"):
            self.send_error(403)
            return
        updater = getattr(self.server, "desktop_updater", None)
        if updater is None:
            self.send_error(404)
            return
        try:
            upstream = updater.open_installer()
        except ValueError:
            self.send_error(409)
            return
        except OSError:
            self.send_error(502)
            return
        with upstream:
            length = upstream.headers.get("Content-Length", "")
            if not length.isascii() or not length.isdecimal() or not 0 < int(length) <= 512 * 1024 * 1024:
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{updater.installer}"')
            self.send_header("Content-Length", length)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                shutil.copyfileobj(upstream, self.wfile, length=128 * 1024)
            except OSError:
                self.close_connection = True

    def serve_font(self):
        name = os.path.basename(self.path.split("?", 1)[0])
        if not name.endswith(".woff2"):
            self.send_error(404)
            return
        self.serve_asset("fonts", name, "font/woff2")

    def serve_asset(self, directory, name, content_type):
        full = self.asset_path(f"{directory}/{name}")
        if not os.path.isfile(full):
            self.send_error(404)
            return
        with open(full, "rb") as handle:
            data = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        cache = "no-store" if getattr(self.server, "desktop_updater", None) else "public, max-age=604800"
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path.startswith("/dashboard/"):
            self.handle_dashboard("POST")
        else:
            self.handle_proxy("POST")

    def handle_dashboard(self, method):
        hosts = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if host not in hosts or (origin and origin != f"http://{host}"):
            self.send_error(403)
            return
        try:
            payload = {}
            if method == "POST":
                if self.headers.get_content_type() != "application/json" or origin != f"http://{host}":
                    self.send_error(403)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                limits = {"/dashboard/relays": 2 * 1024 * 1024, "/dashboard/backup/restore": 24 * 1024 * 1024}
                max_size = limits.get(self.path, 8192)
                if not 0 < length <= max_size:
                    raise ValueError("Invalid request size")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("Expected a JSON object")
            if self.path.startswith("/dashboard/desktop-update/"):
                updater = getattr(self.server, "desktop_updater", None)
                if updater is None:
                    raise LookupError
                if method == "GET" and self.path == "/dashboard/desktop-update/status":
                    data = updater.status()
                elif method == "GET" and self.path == "/dashboard/desktop-update/check":
                    data = updater.check()
                elif method == "GET" and self.path == "/dashboard/desktop-update/installer/progress":
                    data = updater.installer_progress()
                elif method == "POST" and self.path == "/dashboard/desktop-update/installer/start":
                    data = updater.start_installer(payload.get("version"))
                elif method == "POST" and self.path == "/dashboard/desktop-update/installer/install":
                    data = updater.install_installer(payload.get("version"))
                elif method == "POST" and self.path == "/dashboard/desktop-update/apply":
                    data = updater.apply(payload.get("version"))
                elif method == "POST" and self.path == "/dashboard/desktop-update/confirm":
                    data = updater.confirm(payload.get("version"))
                elif method == "POST" and self.path == "/dashboard/desktop-update/rollback":
                    data = updater.rollback()
                else:
                    raise LookupError
            elif self.path == "/dashboard/server-agent":
                data = agent_registry.dispatch(method, payload)
            else:
                data = storage.dispatch(self.path, method, payload)
            status = 200
        except LookupError:
            self.send_error(404)
            return
        except (ValueError, AttributeError) as error:
            data, status = {"error": str(error)}, 400
            if self.path.startswith("/dashboard/desktop-update/") and isinstance(getattr(error, "code", None), str):
                data["code"] = error.code
                status = error.status
        except (storage.CatalogFetchError, agent_transport.AgentTransportError) as error:
            data, status = {"error": str(error)}, 502
        except (OSError, sqlite3.Error):
            data, status = {"error": "خواندن یا ذخیرهٔ دیتابیس محلی ناموفق بود. دسترسی پوشهٔ storage/database را بررسی کنید."}, 500
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self): self.handle_proxy("PUT")
    def do_PATCH(self): self.handle_proxy("PATCH")
    def do_DELETE(self): self.handle_proxy("DELETE")

    def handle_proxy(self, method):
        raw = self.path[len("/proxy/"):]
        ssl_context = None
        if raw.startswith("https/"):
            target_url = "https://" + raw[len("https/"):]
            # RouterOS www-ssl certificates are commonly self-signed.
            ssl_context = ssl._create_unverified_context()
        elif raw.startswith("http/"):
            target_url = "http://" + raw[len("http/"):]
        else:
            target_url = "http://" + raw
        # SSTP REST mutations may echo credentials in success and error responses.
        sstp = urlsplit(target_url).path.rstrip("/").split("/")[:4] == ["", "rest", "interface", "sstp-client"]
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else None

        timeout = 15
        smart_dns_asset = None
        if method == "POST" and urlsplit(target_url).path == "/rest/tool/fetch" and body:
            try:
                fetch_payload = json.loads(body)
            except ValueError:
                fetch_payload = None
            if isinstance(fetch_payload, dict) and fetch_payload.get("url") in tuple(
                SMART_DNS_IMAGE_BASE + name for name in SMART_DNS_IMAGE_NAMES
            ):
                try:
                    smart_dns_asset = resolve_smart_dns_asset(fetch_payload["url"])
                except (OSError, ValueError):
                    self.send_error(502, "Could not resolve the Smart DNS image on GitHub")
                    return
                fetch_payload.update({"url": smart_dns_asset, "http-max-redirect-count": "0"})
                body = json.dumps(fetch_payload).encode("utf-8")
                timeout = 175

        req = urllib.request.Request(target_url, data=body, method=method)
        if "Authorization" in self.headers:
            req.add_header("Authorization", self.headers["Authorization"])
        if "Content-Type" in self.headers:
            req.add_header("Content-Type", self.headers["Content-Type"])

        # Bypass a system proxy (V2Ray and similar) and talk to the LAN router directly.
        handlers = [urllib.request.ProxyHandler({})]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        opener = urllib.request.build_opener(*handlers)

        try:
            with opener.open(req, timeout=timeout) as resp:
                resp_data = resp.read()
                if smart_dns_asset:
                    resp_data = resp_data.replace(smart_dns_asset.encode("utf-8"), b"[release image URL]")
                if sstp and resp_data:
                    resp_data = filter_sstp_response(resp_data)
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(resp_data)
        except urllib.error.HTTPError as e:
            self.send_response(e.code)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            data = b'{"error":"SSTP request failed"}' if sstp else e.read()
            if smart_dns_asset:
                data = data.replace(smart_dns_asset.encode("utf-8"), b"[release image URL]")
            self.wfile.write(data)
        except Exception as e:
            self.send_response(502)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b"SSTP router connection failed" if sstp else f"Router Connection Error: {e}".encode("utf-8"))

def run():
    try:
        storage.initialize_database()
    except (OSError, sqlite3.Error, ValueError) as error:
        raise SystemExit(f"Database initialization failed: {error}") from None

    port = START_PORT
    server = None
    while port < START_PORT + 20:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), ProxyHandler)
            break
        except OSError:
            port += 1

    if not server:
        print("Could not bind to any port.")
        return

    url = f"http://127.0.0.1:{port}"
    print(f"Server is running at {url}")
    print("Press Ctrl+C to stop.")
    server.serve_forever()

if __name__ == "__main__":
    run()
