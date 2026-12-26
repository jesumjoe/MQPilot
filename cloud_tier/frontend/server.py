"""Dedicated dashboard web server: serves React dist/ and proxies /api/ to cloud_tier:5000."""
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
import urllib.error
import urllib.request

DIST_DIR = os.environ.get("DASHBOARD_DIST", "/app/dist")
CLOUD_API_BASE = os.environ.get("CLOUD_API_URL", "http://cloud_tier:5000").rstrip("/")


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIST_DIR, **kwargs)

    def _proxy_api(self) -> None:
        target = f"{CLOUD_API_BASE}{self.path}"
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for k in ("Content-Type", "X-Admin-Token", "Authorization"):
            if k in self.headers:
                headers[k] = self.headers[k]
        req = urllib.request.Request(target, data=body, headers=headers, method=self.command)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=15.0) as resp:
                data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except urllib.error.HTTPError as err:
            data = err.read()
            self.send_response(err.code)
            self.send_header("Content-Type", err.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            msg = f'{{"error":"cloud_tier unreachable: {exc}"}}'.encode("utf-8")
            self.send_response(HTTPStatus.BAD_GATEWAY)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)

    def do_GET(self) -> None:
        if self.path.startswith("/api/"):
            return self._proxy_api()
        rel = self.path.split("?", 1)[0].lstrip("/")
        if rel and not os.path.exists(os.path.join(DIST_DIR, rel)):
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self) -> None:
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), DashboardHandler).serve_forever()
