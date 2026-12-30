# Throwaway spike server. One port, three sites by Host header. Fake data only.
import json, os, socket, sys
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
A, B, HUB = os.environ["SPIKE_A"], os.environ["SPIKE_B"], os.environ["SPIKE_HUB"]
PORT = int(os.environ.get("SPIKE_PORT", "18795"))
HERE = os.path.dirname(os.path.abspath(__file__))
NETLOC = {urlparse(o).netloc: r for o, r in ((A, "app"), (B, "app"), (HUB, "hub"))}
FILES = {"app": {"/app.html", "/fake.html"}, "hub": {"/embed.html", "/top.html"}}
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        role = NETLOC.get(self.headers.get("Host"))
        path = urlparse(self.path).path
        if role is None or path not in FILES[role]:
            self.send_response(404); self.end_headers(); return
        body = open(os.path.join(HERE, path[1:]), "rb").read().replace(
            b"__CONFIG__", json.dumps({"A": A, "B": B, "HUB": HUB}).encode())
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(body)   # deliberately no CORS headers
    def log_message(self, *a): pass
class S(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()
S(("::", PORT), H).serve_forever()
