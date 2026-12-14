"""Tests for the ACS Allow List app.

Run from the repository root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from urllib import request as urlrequest
from urllib.error import HTTPError

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(os.path.dirname(HERE), "acs_allowlist", "bin")
sys.path.insert(0, BIN)
sys.path.insert(0, HERE)

import acs_core  # noqa: E402
import fakes  # noqa: E402


class UrllibSplunkd(object):
    """Minimal splunkd adapter used to drive acs_core directly."""

    def __init__(self, base, session_key):
        self.base, self.key = base, session_key

    def request(self, method, path, params):
        from urllib.parse import urlencode

        from urllib.parse import quote

        url = self.base + quote(path, safe="/")  # encode once, like splunklib
        data = None
        if method == "POST":
            data = urlencode(params).encode()
        else:
            url += "?" + urlencode(params)
        req = urlrequest.Request(url, data=data, method=method,
                                 headers={"Authorization": "Splunk " + self.key})
        try:
            r = urlrequest.urlopen(req)
            return r.getcode(), r.read().decode()
        except HTTPError as e:
            return e.code, e.read().decode()


class Base(unittest.TestCase):
    def setUp(self):
        self.state, self.splunkd_srv, self.acs_srv = fakes.start()
        self.splunkd = UrllibSplunkd(self.splunkd_srv.url, self.state.session_key)
        self.settings = dict(acs_core.DEFAULT_SETTINGS, acs_base_url=self.acs_srv.url)

    def tearDown(self):
        self.splunkd_srv.close()
        self.acs_srv.close()

    def by_step(self, rows):
        return {r["step"]: r for r in rows}


class TestHelpers(unittest.TestCase):
    def test_stack_from_hostname(self):
        f = acs_core.stack_from_hostname
        self.assertEqual(f("sh-i-0fac111xxx742d92c.tenant1.splunkcloud.com"), "sh-i-0fac111xxx742d92c.tenant1")
        self.assertEqual(f("SH-I-0ABC.Tenant1.SplunkCloud.com."), "sh-i-0abc.tenant1")
        self.assertEqual(f("mystack.splunkcloud.com"), "mystack")
        self.assertEqual(f("sh1.gov-stack.splunkcloudgc.com"), "sh1.gov-stack")
        self.assertIsNone(f("splunkcloud.com"))
        self.assertIsNone(f("a..b.splunkcloud.com"))
        self.assertIsNone(f("splunk.internal.example.com"))
        self.assertIsNone(f(None))

    def test_error_text(self):
        self.assertEqual(acs_core.error_text('{"messages":[{"text":"boom"}]}'), "boom")
        self.assertEqual(acs_core.error_text('{"code":"403","message":"nope"}'), "nope")
        self.assertEqual(acs_core.error_text("plain"), "plain")

    def test_explain_403_ip(self):
        res, hint = acs_core.explain_acs_status(403, {"message": "IP address not in allow list"})
        self.assertEqual(res, "FAIL")
        self.assertIn("egress IP", hint)

    def test_load_settings_local_overrides_default(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "default"))
            os.makedirs(os.path.join(d, "local"))
            with open(os.path.join(d, "default", "acs_allowlist.conf"), "w") as fh:
                fh.write("[settings]\nstack =\ntimeout = 15\n")
            with open(os.path.join(d, "local", "acs_allowlist.conf"), "w") as fh:
                fh.write("[settings]\nstack = prod1\n")
            s = acs_core.load_settings(d)
            self.assertEqual(s["stack"], "prod1")
            self.assertEqual(s["timeout"], "15")

    def test_shipped_settings_parse(self):
        s = acs_core.load_settings(os.path.dirname(BIN))
        self.assertEqual(s["acs_base_url"], "https://admin.splunk.com")
        self.assertEqual(acs_core.feature_list(s, "all")[0], "acs")


class TestHttpsProbe(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in ("https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY")}

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _fake_proxy(self, reply):
        import socket
        import threading

        seen = {}
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def serve():
            conn, _ = srv.accept()
            seen["req"] = conn.recv(4096).decode()
            conn.sendall(reply)
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        return srv, seen

    def test_https_probe_goes_through_proxy_env(self):
        srv, seen = self._fake_proxy(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        os.environ["https_proxy"] = os.environ["HTTPS_PROXY"] = "http://u:s3cret@127.0.0.1:%d" % srv.getsockname()[1]
        os.environ["no_proxy"] = os.environ["NO_PROXY"] = ""
        with self.assertRaises(OSError):
            acs_core.probe_https("https://admin.splunk.com", 5)
        srv.close()
        self.assertTrue(seen["req"].startswith("CONNECT admin.splunk.com:443"))
        shown = acs_core.https_proxy_for("admin.splunk.com")
        self.assertNotIn("s3cret", shown)
        self.assertIn("***@127.0.0.1", shown)

    def test_probe_returns_http_status(self):
        state, splunkd_srv, acs_srv = fakes.start()
        try:
            self.assertEqual(acs_core.probe_https(acs_srv.url, 5), 404)
        finally:
            splunkd_srv.close()
            acs_srv.close()


class TestConnectivity(Base):
    def run_test(self, **kw):
        return acs_core.run_connectivity_test(self.splunkd, "alice", self.settings, **kw)

    def test_happy_path(self):
        rows = self.run_test()
        steps = self.by_step(rows)
        self.assertEqual(steps["user_context"]["status"], "PASS")
        self.assertEqual(steps["stack"]["status"], "INFO")  # auto-detected
        self.assertIn("stack=sh-i-0abc123.tenant1 (auto-detected from server/info host="
                      "sh-i-0abc123.tenant1.splunkcloud.com)", steps["stack"]["detail"])
        self.assertEqual(steps["token_create"]["status"], "PASS")
        self.assertEqual(steps["acs_auth"]["status"], "PASS")
        self.assertIn("2 subnet(s)", steps["allowlist_v4:search-api"]["detail"])
        self.assertIn("0 explicit", steps["allowlist_v6:search-api"]["detail"])
        self.assertEqual(steps["token_delete"]["status"], "PASS")
        self.assertEqual(steps["summary"]["status"], "PASS")
        # token was created for the calling user and cleaned up
        self.assertEqual(self.state.deleted, ["tok1"])
        self.assertEqual(self.state.tokens, {})
        # ACS only ever saw the ephemeral JWT, never the session key
        acs_calls = [c for c in self.state.calls if c[0] == "acs"]
        probe = [c for c in acs_calls if c[2] == "/"]
        api = [c for c in acs_calls if c[2] != "/"]
        self.assertEqual([c[3] for c in probe], [""])  # reachability probe sends no credentials
        self.assertTrue(api and all(c[3].startswith("Bearer ey") for c in api))

    def test_explicit_dotted_stack(self):
        steps = self.by_step(self.run_test(stack_arg="sh-i-0abc123.tenant1"))
        self.assertEqual(steps["stack"]["status"], "PASS")
        self.assertIn("stack=sh-i-0abc123.tenant1 (search argument)", steps["stack"]["detail"])
        self.assertEqual(steps["summary"]["status"], "PASS")
        acs_paths = [c[2] for c in self.state.calls if c[0] == "acs" and c[2] != "/"]
        self.assertTrue(acs_paths and all(p.startswith("/sh-i-0abc123.tenant1/adminconfig/v2/")
                                          for p in acs_paths), acs_paths)

    def test_explicit_stack_wrong(self):
        rows = self.run_test(stack_arg="otherstack")
        steps = self.by_step(rows)
        self.assertEqual(steps["stack"]["status"], "PASS")
        self.assertEqual(steps["acs_auth"]["status"], "FAIL")
        self.assertIn("401", steps["acs_auth"]["hint"])
        self.assertEqual(steps["summary"]["status"], "FAIL")
        self.assertEqual(self.state.tokens, {})  # still cleaned up

    def test_token_auth_disabled(self):
        self.state.token_create_status = 400
        steps = self.by_step(self.run_test())
        self.assertEqual(steps["token_create"]["status"], "FAIL")
        self.assertIn("Token authentication is disabled", steps["token_create"]["detail"])
        self.assertEqual(steps["acs_auth"]["status"], "SKIP")
        self.assertNotIn("token_delete", steps)

    def test_missing_capability_and_403(self):
        self.state.capabilities = ["edit_tokens_own"]
        self.state.acs_forbidden_features = {"search-api"}
        steps = self.by_step(self.run_test())
        self.assertEqual(steps["user_context"]["status"], "WARN")
        self.assertIn("acs_list_ip_allow_list", steps["user_context"]["detail"])
        self.assertEqual(steps["allowlist_v4:search-api"]["status"], "FAIL")
        self.assertIn("Forbidden", steps["allowlist_v4:search-api"]["hint"])

    def test_no_stack(self):
        self.state.host = "onprem.example.com"
        steps = self.by_step(self.run_test())
        self.assertEqual(steps["stack"]["status"], "FAIL")
        self.assertIn("host=onprem.example.com", steps["stack"]["detail"])
        self.assertEqual(steps["acs_auth"]["status"], "SKIP")
        self.assertEqual(self.state.tokens, {})

    def test_unreachable_acs(self):
        self.settings["acs_base_url"] = "http://127.0.0.1:1"
        steps = self.by_step(self.run_test())
        self.assertEqual(steps["tls"]["status"], "FAIL")
        self.assertEqual(self.state.tokens, {})

    def test_acs_feature_ipv4_only(self):
        steps = self.by_step(self.run_test(feature="acs"))
        self.assertEqual(steps["allowlist_v6:acs"]["status"], "SKIP")

    def test_session_key_direct_optional(self):
        steps = self.by_step(self.run_test(session_key="SESSIONKEY123", try_session_key=True))
        self.assertEqual(steps["session_key_direct"]["status"], "INFO")
        steps = self.by_step(self.run_test(session_key="SESSIONKEY123"))
        self.assertNotIn("session_key_direct", steps)


class TestValidationAndConfig(Base):
    def run_test(self, **kw):
        return acs_core.run_connectivity_test(self.splunkd, "alice", self.settings, **kw)

    def test_username_with_at_sign_token_deleted(self):
        self.state.username = "svc.acs@corp"
        steps = self.by_step(acs_core.run_connectivity_test(self.splunkd, "svc.acs@corp", self.settings))
        self.assertEqual(steps["token_delete"]["status"], "PASS", steps["token_delete"])
        self.assertEqual(self.state.tokens, {})
        deletes = [c[2] for c in self.state.calls if c[1] == "DELETE"]
        self.assertEqual(deletes, ["/services/authorization/tokens/svc.acs@corp"])

    def test_invalid_stack_names_rejected_before_any_call(self):
        for bad in ("..", "../x", "a/b", "my stack", "x?y=1", "-lead", "a" * 64,
                    ".lead", "trail.", "a..b", "a.-b", "a.%2e"):
            self.state.calls[:] = []
            steps = self.by_step(self.run_test(stack_arg=bad))
            self.assertEqual(steps["stack"]["status"], "FAIL", bad)
            self.assertEqual(steps["token_create"]["status"], "SKIP", bad)
            # Only the unauthenticated reachability probe (GET /) may reach ACS.
            acs_calls = [c for c in self.state.calls if c[0] == "acs"]
            self.assertTrue(all(c[2] == "/" and c[3] == "" for c in acs_calls), (bad, acs_calls))
            self.assertFalse([c for c in self.state.calls if c[1] == "POST"], bad)

    def test_invalid_stack_in_conf(self):
        self.settings["stack"] = "../evil"
        steps = self.by_step(self.run_test())
        self.assertIn("acs_allowlist.conf", steps["stack"]["detail"])
        self.assertEqual(steps["stack"]["status"], "FAIL")

    def test_invalid_feature(self):
        steps = self.by_step(self.run_test(stack_arg="mystack", feature="../status"))
        self.assertEqual(steps["feature"]["status"], "FAIL")
        self.assertEqual(steps["allowlist_v4:../status"]["status"], "SKIP")
        rows = list(acs_core.fetch_allowlists(self.splunkd, "alice", self.settings,
                                              stack_arg="mystack", features="hec,../status"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "FAIL")
        self.assertEqual(self.state.tokens, {})

    def test_bad_timeout_and_ttl_fall_back(self):
        self.settings.update(timeout="abc", token_ttl="5 minutes")
        steps = self.by_step(self.run_test(stack_arg="mystack"))
        self.assertEqual(steps["config"]["status"], "WARN")
        self.assertIn("timeout", steps["config"]["detail"])
        self.assertIn("token_ttl", steps["config"]["detail"])
        self.assertEqual(steps["summary"]["status"], "PASS")

    def test_bad_base_url_is_config_fail_not_crash(self):
        for url in ("not a url", "ftp://x", "https://", "https://host:notaport"):
            self.settings["acs_base_url"] = url
            rows = self.run_test(stack_arg="mystack")
            steps = self.by_step(rows)
            self.assertEqual(steps["summary"]["status"], "FAIL", url)
            self.assertNotIn("token_delete", steps, url)
            self.assertEqual(self.state.tokens, {})
            rows = list(acs_core.fetch_allowlists(self.splunkd, "alice", self.settings, stack_arg="mystack"))
            self.assertEqual(rows[0]["status"], "FAIL", url)

    def test_validators(self):
        self.assertTrue(acs_core.valid_stack("my-stack1"))
        self.assertFalse(acs_core.valid_stack("my-stack-"))
        self.assertTrue(acs_core.valid_stack("sh-i-0fac111xxx742d92c.tenant1"))
        self.assertFalse(acs_core.valid_stack("a." * 127 + "a"))  # > 253 chars
        self.assertTrue(acs_core.valid_feature("search-api"))
        self.assertFalse(acs_core.valid_feature("Search_API"))


class TestAllowlists(Base):
    def test_all_features(self):
        rows = list(acs_core.fetch_allowlists(self.splunkd, "alice", self.settings))
        subnets = {(r["feature"], r["ip_version"], r["subnet"]) for r in rows if r["status"] == "PASS"}
        self.assertIn(("hec", "IPv6", "2001:db8::/32"), subnets)
        self.assertIn(("search-api", "IPv4", "203.0.113.0/24"), subnets)
        self.assertFalse(any(r["feature"] == "acs" and r["ip_version"] == "IPv6" for r in rows))
        empty = [r for r in rows if r["status"] == "INFO"]
        self.assertTrue(empty)
        self.assertEqual(self.state.tokens, {})

    def test_wrong_stack_stops_after_one_row(self):
        rows = list(acs_core.fetch_allowlists(self.splunkd, "alice", self.settings, stack_arg="nope"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "FAIL")
        self.assertEqual(self.state.tokens, {})

    def test_ipv4_single_feature(self):
        rows = list(acs_core.fetch_allowlists(self.splunkd, "alice", self.settings,
                                              features="hec", ip_version="4"))
        self.assertEqual([r["subnet"] for r in rows], ["192.0.2.0/24"])


def chunk(meta, body=""):
    m, b = json.dumps(meta).encode(), body.encode()
    return b"chunked 1.0,%d,%d\n" % (len(m), len(b)) + m + b


def parse_chunks(data):
    out = []
    while data:
        header, data = data.split(b"\n", 1)
        _, mlen, blen = header.decode().split(",")
        mlen, blen = int(mlen), int(blen)
        meta, body, data = data[:mlen], data[mlen:mlen + blen], data[mlen + blen:]
        out.append((json.loads(meta), body.decode()))
    return out


class TestSearchCommandProtocol(Base):
    """Runs the real command scripts through Splunk's chunked (v2) protocol,
    with splunklib talking to the fake splunkd as the calling user."""

    def run_command(self, script, args):
        with tempfile.TemporaryDirectory() as app:
            # Copy-free: point the app dir at a temp local/ override via env-less conf
            searchinfo = {
                "args": args, "raw_args": args, "dispatch_dir": app, "sid": "123",
                "app": "acs_allowlist", "owner": "alice", "username": "alice",
                "session_key": self.state.session_key, "splunkd_uri": self.splunkd_srv.url,
                "splunk_version": "9.3.0", "search": "| x", "command": script[:-3],
                "maxresultrows": 50000, "earliest_time": "0", "latest_time": "0",
            }
            stdin = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
            stdin += chunk({"action": "execute", "finished": True})
            local_conf = os.path.join(os.path.dirname(BIN), "local", "acs_allowlist.conf")
            os.makedirs(os.path.dirname(local_conf), exist_ok=True)
            with open(local_conf, "w") as fh:
                fh.write("[settings]\nacs_base_url = %s\n" % self.acs_srv.url)
            try:
                proc = subprocess.run([sys.executable, os.path.join(BIN, script)],
                                      input=stdin, capture_output=True, timeout=60)
            finally:
                os.remove(local_conf)
                os.rmdir(os.path.dirname(local_conf))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        chunks = parse_chunks(proc.stdout)
        body = "".join(b for _, b in chunks)
        import csv
        import io

        rows = list(csv.DictReader(io.StringIO(body)))
        return chunks, [{k: v for k, v in r.items() if not k.startswith("__mv_")} for r in rows]

    def test_acstest_command(self):
        chunks, rows = self.run_command("acstest.py", ["feature=hec"])
        # distributed=False -> "stateful": runs only on the search head, never on indexers
        self.assertEqual(chunks[0][0].get("type"), "stateful", chunks[0][0])
        steps = {r["step"]: r for r in rows}
        self.assertEqual(steps["summary"]["status"], "PASS", rows)
        self.assertIn("1 subnet(s): 192.0.2.0/24", steps["allowlist_v4:hec"]["detail"])
        self.assertEqual(self.state.tokens, {})

    def test_acsallowlist_command(self):
        _, rows = self.run_command("acsallowlist.py", ["feature=hec,search-api", "ip_version=both"])
        got = sorted((r["feature"], r["ip_version"], r["subnet"]) for r in rows if r["status"] == "PASS")
        self.assertEqual(got, [("hec", "IPv4", "192.0.2.0/24"), ("hec", "IPv6", "2001:db8::/32"),
                               ("search-api", "IPv4", "198.51.100.7/32"),
                               ("search-api", "IPv4", "203.0.113.0/24")])

    def test_acsallowlist_token_failure_row(self):
        self.state.token_create_status = 403
        _, rows = self.run_command("acsallowlist.py", [])
        self.assertEqual(rows[0]["status"], "FAIL")
        self.assertIn("ephemeral token", rows[0]["message"])


if __name__ == "__main__":
    unittest.main()
