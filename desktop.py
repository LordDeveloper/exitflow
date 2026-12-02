import json
from pathlib import Path
import re
import secrets
import sys
import tempfile
from threading import Thread

from PySide6.QtCore import QLockFile, QStandardPaths, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PySide6.QtWebEngineCore import (
    QWebEnginePage, QWebEngineProfile, QWebEngineSettings, QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox

from shiboken6 import delete

import server
from src import storage


PORT = 17842
ORIGIN = f"http://127.0.0.1:{PORT}"
ROOT = Path(__file__).resolve().parent
REPOSITORY = "LordDeveloper/exitflow"
INSTALLER = "Exitflow-Windows-x64-Setup.exe" if sys.platform == "win32" else "exitflow-linux-amd64.deb"


def version_tuple(tag):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag, re.ASCII)
    return tuple(map(int, match.groups())) if match else None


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

        self.network = QNetworkAccessManager(self)
        menu = self.menuBar().addMenu("برنامه")
        self.update_action = menu.addAction("بررسی به‌روزرسانی…", self.check_update)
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
                request.open('GET', '/dashboard/credentials', false);
                request.send();
                return request.status === 200 && Boolean(document.getElementById('logoutBtn'));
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

    def check_update(self):
        self.update_action.setEnabled(False)
        request = QNetworkRequest(QUrl(f"https://api.github.com/repos/{REPOSITORY}/releases/latest"))
        request.setTransferTimeout(15000)
        request.setRawHeader(b"Accept", b"application/vnd.github+json")
        request.setRawHeader(b"User-Agent", b"Exitflow")
        reply = self.network.get(request)
        reply.finished.connect(lambda: self.show_update(reply))

    def show_update(self, reply):
        self.update_action.setEnabled(True)
        try:
            if reply.error() != QNetworkReply.NetworkError.NoError:
                raise ValueError
            release = json.loads(bytes(reply.readAll()))
            tag = release["tag_name"]
            candidate = version_tuple(tag)
            current = version_tuple(app_version())
            if candidate is None or current is None:
                raise ValueError
            if candidate <= current:
                QMessageBox.information(self, "Exitflow", f"نسخهٔ نصب‌شده به‌روز است ({app_version()}).")
                return
            if not any(asset.get("name") == INSTALLER for asset in release.get("assets", [])):
                QMessageBox.information(self, "Exitflow", f"بستهٔ نصب نسخهٔ {tag} هنوز در GitHub منتشر نشده است.")
                return
            answer = QMessageBox.question(
                self, "به‌روزرسانی Exitflow",
                f"نسخهٔ {tag} آماده است. صفحهٔ دانلود بستهٔ نصب در مرورگر باز شود؟ پس از دانلود، Exitflow را ببندید و بسته را نصب کنید.",
            )
            if answer == QMessageBox.StandardButton.Yes:
                url = QUrl(f"https://github.com/{REPOSITORY}/releases/download/{tag}/{INSTALLER}")
                if not QDesktopServices.openUrl(url):
                    QMessageBox.warning(self, "Exitflow", "باز کردن لینک دانلود در مرورگر ممکن نبود.")
        except (ValueError, KeyError, TypeError, AttributeError):
            QMessageBox.warning(self, "Exitflow", "بررسی به‌روزرسانی ممکن نبود. اتصال به GitHub را بررسی کنید.")
        finally:
            reply.deleteLater()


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
