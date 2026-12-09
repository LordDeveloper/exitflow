"""Run the Windows desktop dashboard service for the lifetime of its parent window."""

import json
from pathlib import Path
import sys
from threading import Thread

import server
from src import storage
from src.desktop_update import DesktopUpdate


def main():
    data = Path(sys.argv[1])
    token = sys.stdin.buffer.readline().strip()
    if len(token) != 64:
        raise SystemExit("Missing desktop session token")
    data.mkdir(parents=True, exist_ok=True)
    storage.DB_PATH = data / "exitflow.sqlite"
    storage.initialize_database()
    with server.ThreadingHTTPServer(("127.0.0.1", 17842), server.ProxyHandler) as httpd:
        httpd.desktop_token = token
        def install_verified(path):
            print(json.dumps({"event": "install_update", "path": str(path)}), flush=True)

        httpd.desktop_updater = DesktopUpdate(server.ASSET_ROOT, data, "Exitflow-Windows-x64-Setup.exe",
                                             install_callback=install_verified)
        worker = Thread(target=httpd.serve_forever)
        worker.start()
        try:
            print("READY", flush=True)
            for line in sys.stdin.buffer:
                try:
                    message = json.loads(line)
                except (ValueError, UnicodeError):
                    continue
                if isinstance(message, dict) and message.get("event") == "installer_launch_failed":
                    httpd.desktop_updater.installer_job.launch_failed()
        finally:
            httpd.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
