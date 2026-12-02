from pathlib import Path
import secrets
import sys
import tempfile
from threading import Thread

from PySide6.QtCore import QLockFile, QStandardPaths, QTimer, QUrl
from PySide6.QtGui import QIcon
from PySide6.QtWebEngineCore import (
    QWebEnginePage, QWebEngineProfile, QWebEngineSettings, QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox

from shiboken6 import delete

import server
from src import storage
from src.desktop_update import DesktopUpdate


PORT = 17842
ORIGIN = f"http://127.0.0.1:{PORT}"
ROOT = Path(__file__).resolve().parent
INSTALLER = "exitflow-linux-amd64.deb"


def app_version():
    path = ROOT / "desktop-version.txt"
    return path.read_text(encoding="utf-8").strip() if path.is_file() else "0.0.0"


class DashboardRequests(QWebEngineUrlRequestInterceptor):
    def __init__(self, token, parent):
        super().__init__(parent)
        self.token = token

    def interceptRequest(self, request):
        url = request.requestUrl()
        if url.scheme() in {"blob", "data", "about"}:
            return
        if url.scheme() == "http" and url.host() == "127.0.0.1" and url.port() == PORT:
            request.setHttpHeader(b"X-Exitflow-Desktop", self.token)
        else:
            request.block(True)


class DashboardPage(QWebEnginePage):
    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        return url.scheme() == "http" and url.host() == "127.0.0.1" and url.port() == PORT


class ExitflowWindow(QMainWindow):
    def __init__(self, data, token, smoke_test):
        super().__init__()
        self.setWindowTitle("Exitflow")
        self.resize(1320, 900)

        if smoke_test:
            self.profile = QWebEngineProfile(self)
        else:
            self.profile = QWebEngineProfile("Exitflow", self)
            self.profile.setPersistentStoragePath(str(data / "web"))
            self.profile.setCachePath(str(data / "cache"))
        self.interceptor = DashboardRequests(token, self.profile)
        self.profile.setUrlRequestInterceptor(self.interceptor)
        self.profile.downloadRequested.connect(self.save_download)
        self.view = QWebEngineView(self)
        self.page = DashboardPage(self.profile, self.view)
        self.page.settings().setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, False)
        self.view.setPage(self.page)
        self.setCentralWidget(self.view)

        menu = self.menuBar().addMenu("برنامه")
        menu.addAction("خروج", self.close)

        if smoke_test:
            self.view.loadFinished.connect(self.finish_smoke_test)
            QTimer.singleShot(25000, lambda: QApplication.exit(1))
        self.view.load(QUrl(ORIGIN))

    def finish_smoke_test(self, loaded):
        if not loaded:
            QApplication.exit(1)
            return
        self.page.runJavaScript(
            """
            (() => {
                const request = new XMLHttpRequest();
                request.open('GET', '/dashboard/desktop-update/status', false);
                request.send();
                return request.status === 200 && JSON.parse(request.responseText).installed_version &&
                            document.getElementById('desktopUpdateBtn')?.hidden === false;
            })()
            """,
            lambda ready: QApplication.exit(0 if ready else 1),
        )

    def save_download(self, download):
        destination, _ = QFileDialog.getSaveFileName(
            self, "ذخیره فایل", str(Path.home() / download.suggestedFileName())
        )
        if destination:
            path = Path(destination)
            download.setDownloadDirectory(str(path.parent))
            download.setDownloadFileName(path.name)
            download.accept()
        else:
            download.cancel()

def run(app, data, smoke_test):
    try:
        data.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = QLockFile(str(data / "exitflow.lock"))
        if not lock.tryLock(0):
            QMessageBox.information(None, "Exitflow", "Exitflow در حال اجراست یا پوشهٔ داده قابل نوشتن نیست.")
            return 1
        storage.DB_PATH = data / "exitflow.sqlite"
        storage.initialize_database()
        token = secrets.token_hex(32).encode("ascii")
        httpd = server.ThreadingHTTPServer(("127.0.0.1", PORT), server.ProxyHandler)
        httpd.desktop_token = token
        httpd.desktop_updater = DesktopUpdate(ROOT, data, INSTALLER)
    except Exception as error:
        if smoke_test:
            raise
        QMessageBox.critical(None, "Exitflow", f"اجرای Exitflow ممکن نبود.\n{error}")
        return 1

    with httpd:
        worker = Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        try:
            window = ExitflowWindow(data, token, smoke_test)
            window.show()
            return app.exec()
        finally:
            httpd.shutdown()
            worker.join()
            if "window" in locals():
                delete(window.page)
                delete(window)
            lock.unlock()


def main():
    smoke_test = "--smoke-test" in sys.argv
    app = QApplication([sys.argv[0]])
    app.setApplicationName("Exitflow")
    app.setApplicationVersion(app_version())
    icon = QIcon(str(ROOT / "assets" / "exitflow.png"))
    app.setWindowIcon(icon)
    if smoke_test and icon.pixmap(32, 32).isNull():
        return 1
    if smoke_test:
        with tempfile.TemporaryDirectory(prefix="exitflow-smoke-") as directory:
            return run(app, Path(directory), True)
    data = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation))
    return run(app, data, False)


if __name__ == "__main__":
    sys.exit(main())
