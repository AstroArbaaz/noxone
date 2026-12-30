"""A small Python app behind the NoxOne gateway. Standard library only."""
import hashlib, hmac, json, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlencode, urlsplit

SECRET = os.environ["NOXONE_SECRET"]
PAGE = Path(__file__).parent.parent / "index.html"
users = {}
lock = threading.Lock()


def hashed(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


class App(BaseHTTPRequestHandler):
    def reply(self, status, body, headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html" if isinstance(body, bytes) else "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def handle_request(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return self.reply(400, {"why": "Invalid JSON."})
        if not isinstance(body, dict):
            return self.reply(400, {"why": "Expected a JSON object."})
        # Only the gateway knows the secret, so nobody can skip it.
        if not hmac.compare_digest(self.headers.get("X-NoxOne-Secret", ""), SECRET):
            return self.reply(403, {"why": "Use the gateway."})
        route = f"{self.command} {urlsplit(self.path).path}"
        if route == "GET /":
            return self.reply(200, PAGE.read_bytes())

        if route in ("POST /api/signup", "POST /api/login"):
            name, password = str(body.get("name", "")), str(body.get("password", ""))
            with lock:
                user = users.get(name)
                if route.endswith("signup"):
                    if not name or not password or user:
                        return self.reply(400, {"why": "Pick another name."})
                    salt = os.urandom(16)
                    users[name] = {"salt": salt, "hash": hashed(password, salt), "balance": 1000, "email": ""}
                elif not user or not hmac.compare_digest(hashed(password, user["salt"]), user["hash"]):
                    return self.reply(401, {"why": "Wrong name or password."})
            # Tell the gateway who signed in. trusted=1 only right after signup.
            who = {"id": name, "name": name, "trusted": "1" if route.endswith("signup") else "0"}
            return self.reply(200, {"ok": True}, {"X-NoxOne-Login": urlencode(who)})

        # The gateway has already checked the session and the rule for this route.
        with lock:
            user = users.get(unquote(self.headers.get("X-NoxOne-User", "")))
            if not user:
                return self.reply(401, {"why": "Sign in first."})
            if route == "GET /api/me":
                return self.reply(200, {"balance": user["balance"], "email": user["email"]})
            if route == "POST /api/transfer":
                amount = body.get("amount")
                if type(amount) is not int or not 1 <= amount <= user["balance"]:
                    return self.reply(400, {"why": "Invalid amount."})
                user["balance"] -= amount
                return self.reply(200, {"balance": user["balance"]})
            if route == "POST /api/email":
                user["email"] = str(body.get("email", ""))
                return self.reply(200, {"email": user["email"]})
            if route == "POST /api/logout":
                return self.reply(200, {"ok": True}, {"X-NoxOne-Logout": "1"})
        self.reply(404, {"why": "Not found."})

    do_GET = do_POST = handle_request

    def log_message(self, *args):
        pass


port = int(os.environ.get("PORT", "8000"))
server = ThreadingHTTPServer(("127.0.0.1", port), App)
print(f"Python app on port {port}", flush=True)
server.serve_forever()
