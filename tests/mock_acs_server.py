"""Stand-alone mock of the Splunk Cloud Admin Config Service for local demos.

    python3 tests/mock_acs_server.py --port 8765 --stack mystack

Then set in acs_allowlist/local/acs_allowlist.conf:

    [settings]
    acs_base_url = http://127.0.0.1:8765
    stack = mystack

It accepts any Bearer JWT (it cannot validate splunkd-issued tokens) and serves
sample allow lists. For local development and demos only.
"""
import argparse
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SAMPLE = {
    ("acs", 4): ["198.51.100.10/32"],
    ("search-api", 4): ["203.0.113.0/24", "198.51.100.7/32"],
    ("search-ui", 4): ["0.0.0.0/0"],
    ("hec", 4): ["192.0.2.0/24", "198.51.100.64/26"],
    ("hec", 6): ["2001:db8:1::/48"],
    ("s2s", 4): ["192.0.2.0/24", "203.0.113.128/25", "198.51.100.200/32"],
    ("s2s", 6): ["2001:db8:2::/48"],
    ("idm-api", 4): [],
}


def jwt_subject(auth):
    try:
        payload = auth.split(" ", 1)[1].split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("sub")
    except Exception:  # noqa: BLE001
        return None


def make_handler(stack, deny_users=()):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            print("mock-acs: " + fmt % args)

        def send(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parts = self.path.split("?")[0].strip("/").split("/")
            if not self.headers.get("Authorization", "").startswith("Bearer ey"):
                return self.send(401, {"code": "401-unauthorized", "message": "missing or invalid JWT"})
            if len(parts) < 4 or parts[1:3] != ["adminconfig", "v2"]:
                return self.send(404, {"code": "404-not-found", "message": "not found"})
            if parts[0] != stack:
                return self.send(401, {"code": "401-unauthorized",
                                       "message": "token is not valid for stack %s" % parts[0]})
            user = jwt_subject(self.headers["Authorization"])
            rest = parts[3:]
            if user in deny_users and rest != ["status"]:
                return self.send(403, {"code": "403-forbidden",
                                       "message": "user %s does not have the required capability" % user})
            if rest == ["status"]:
                return self.send(200, {"infrastructure": {"stackType": "victoria", "status": "Ready"},
                                       "messages": {"restarts": []}})
            if len(rest) == 3 and rest[0] == "access" and rest[2] in ("ipallowlists", "ipallowlists-v6"):
                version = 6 if rest[2].endswith("v6") else 4
                return self.send(200, {"subnets": SAMPLE.get((rest[1], version), [])})
            return self.send(404, {"code": "404-not-found", "message": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--stack", default="mystack")
    ap.add_argument("--deny-user", action="append", default=[],
                    help="simulate ACS refusing this user's capability (JWT sub)")
    args = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.stack, set(args.deny_user))).serve_forever()


if __name__ == "__main__":
    main()
