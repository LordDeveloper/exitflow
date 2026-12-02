"""Run the Windows desktop dashboard service for the lifetime of its parent window."""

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
        httpd.desktop_updater = DesktopUpdate(server.ASSET_ROOT, data, "Exitflow-Windows-x64-Setup.exe")
        worker = Thread(target=httpd.serve_forever)
        worker.start()
        try:
            print("READY", flush=True)
            sys.stdin.buffer.read()
        finally:
            httpd.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
