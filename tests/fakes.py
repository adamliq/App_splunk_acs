"""Fake splunkd and ACS HTTP servers used by the tests."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse


def make_jwt(jti):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return "%s.%s.sig" % (b64({"alg": "none"}), b64({"jti": jti, "sub": "alice"}))


class State(object):
    def __init__(self):
        self.reset()

    def reset(self):
        self.session_key = "SESSIONKEY123"
        self.username = "alice"
        self.capabilities = ["acs_list_ip_allow_list", "edit_tokens_own", "search"]
        self.host = "sh-i-0abc123.tenant1.splunkcloud.com"
        self.token_create_status = 201
        self.tokens = {}  # id -> jwt
        self.deleted = []
        self.calls = []
        self.allowlists = {
            ("search-api", 4): ["203.0.113.0/24", "198.51.100.7/32"],
            ("hec", 4): ["192.0.2.0/24"],
            ("hec", 6): ["2001:db8::/32"],
        }
        self.acs_forbidden_features = set()
        self.acs_stacks = {"mystack", "sh-i-0abc123.tenant1"}


class _Server(object):
    def __init__(self, handler_cls, state):
        self.state = state
        handler = type("H", (handler_cls,), {"state": state})
        self.httpd = HTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _Base(BaseHTTPRequestHandler):
    state = None

    def log_message(self, *args):
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _params(self):
        u = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(u.query).items()}
        u = u._replace(path=unquote(u.path))
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            params.update({k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()})
        return u.path, params


class SplunkdHandler(_Base):
    def _auth_ok(self):
        return self.headers.get("Authorization") == "Splunk " + self.state.session_key

    def _handle(self, method):
        path, params = self._params()
        self.state.calls.append(("splunkd", method, path, params))
        if not self._auth_ok():
            return self._send(401, {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]})
        s = self.state
        if method == "GET" and path == "/services/authentication/current-context":
            return self._send(200, {"entry": [{"content": {
                "username": s.username, "roles": ["user", "acs_reader"], "capabilities": s.capabilities}}]})
        if method == "GET" and path == "/services/server/info/server-info":
            # Like Splunk Cloud: host is the FQDN, serverName/host_fqdn differ.
            return self._send(200, {"entry": [{"content": {
                "host": s.host, "host_fqdn": "ip-10-0-0-1.ec2.internal", "serverName": "sh-i-0abc123"}}]})
        if method == "POST" and path == "/services/authorization/tokens":
            if s.token_create_status != 201:
                return self._send(s.token_create_status, {"messages": [{"type": "ERROR", "text": "Token authentication is disabled"}]})
            assert params["name"] == s.username, params
            tid = "tok%d" % (len(s.tokens) + 1)
            s.tokens[tid] = make_jwt(tid)
            return self._send(201, {"entry": [{"name": "tokens", "content": {"id": tid, "token": s.tokens[tid]}}]})
        if method == "DELETE" and path == "/services/authorization/tokens/" + s.username:
            tid = params.get("id")
            if tid in s.tokens:
                s.deleted.append(tid)
                del s.tokens[tid]
                return self._send(200, {"messages": []})
            return self._send(404, {"messages": [{"type": "ERROR", "text": "no such token"}]})
        return self._send(404, {"messages": [{"type": "ERROR", "text": "unknown " + path}]})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_DELETE(self):
        self._handle("DELETE")


class AcsHandler(_Base):
    def do_GET(self):
        path, _ = self._params()
        s = self.state
        auth = self.headers.get("Authorization", "")
        s.calls.append(("acs", "GET", path, auth))
        parts = path.strip("/").split("/")
        # /<stack>/adminconfig/v2/...
        if len(parts) < 4 or parts[1:3] != ["adminconfig", "v2"]:
            return self._send(404, {"code": "404-not-found", "message": "not found"})
        if parts[0] not in s.acs_stacks:
            return self._send(401, {"code": "401-unauthorized", "message": "token not valid for stack"})
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        if token not in s.tokens.values():
            return self._send(401, {"code": "401-unauthorized", "message": "invalid token"})
        rest = parts[3:]
        if rest == ["status"]:
            return self._send(200, {"infrastructure": {"stackType": "victoria", "status": "Ready"}})
        if len(rest) == 3 and rest[0] == "access" and rest[2] in ("ipallowlists", "ipallowlists-v6"):
            feature = rest[1]
            if feature in s.acs_forbidden_features:
                return self._send(403, {"code": "403-forbidden", "message": "user lacks capability acs_list_ip_allow_list"})
            version = 6 if rest[2].endswith("v6") else 4
            return self._send(200, {"subnets": s.allowlists.get((feature, version), [])})
        return self._send(404, {"code": "404-not-found", "message": "not found"})


def start():
    state = State()
    return state, _Server(SplunkdHandler, state), _Server(AcsHandler, state)
