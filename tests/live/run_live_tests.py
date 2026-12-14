"""Live tests against a running Splunk Enterprise with acs_allowlist installed.

Prerequisites (see tests/live/README.md):
  * Splunk running on https://127.0.0.1:8089, admin password in SPLUNK_ADMIN_PW
  * Mock ACS:  python3 tests/mock_acs_server.py --port 8765 --stack mystack --deny-user bob
  * App "zz_cloud_sim" defining the Cloud-only capabilities (created by this script)

Run:  SPLUNK_ADMIN_PW=... python3 tests/live/run_live_tests.py
"""
import concurrent.futures
import json
import os
import ssl
import subprocess
import sys
import time
import traceback
from base64 import b64encode
from urllib import parse, request
from urllib.error import HTTPError

SPLUNKD = os.environ.get("SPLUNKD", "https://127.0.0.1:8089")
SPLUNK_HOME = os.environ.get("SPLUNK_HOME", "/opt/splunk")
ADMIN = ("admin", os.environ.get("SPLUNK_ADMIN_PW", "Changeme123!"))
MOCK = os.environ.get("MOCK_ACS", "http://127.0.0.1:8765")
APP_DIR = os.path.join(SPLUNK_HOME, "etc", "apps", "acs_allowlist")
LOCAL_CONF = os.path.join(APP_DIR, "local", "acs_allowlist.conf")
CTX = ssl._create_unverified_context()  # local splunkd self-signed cert (test only)

USERS = {
    "alice": ("Alice123!pw", "acs_reader"),
    "bob": ("Bob123!pw", "user"),
    "carol": ("Carol123!pw", "no_tokens"),
    "svc.acs@corp": ("Svc123!pw", "acs_reader"),
}
RESULTS = []
T_START = time.time()


# --------------------------------------------------------------------------- helpers
def call(method, path, auth=ADMIN, **params):
    data = None
    url = SPLUNKD + path
    params.setdefault("output_mode", "json")
    if method == "GET":
        url += "?" + parse.urlencode(params)
    else:
        data = parse.urlencode(params).encode()
    req = request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Basic " + b64encode(("%s:%s" % auth).encode()).decode())
    try:
        with request.urlopen(req, context=CTX, timeout=120) as r:
            return r.status, r.read().decode()
    except HTTPError as e:
        return e.code, e.read().decode()


def search(user, spl):
    """Run a blocking search job as user. Returns (rows, messages) - messages include
    errors raised by the custom commands (the export endpoint drops those)."""
    pw = USERS[user][0] if user in USERS else ADMIN[1]
    auth = (user, pw)
    status, body = call("POST", "/servicesNS/-/acs_allowlist/search/jobs", auth=auth,
                        search=spl, exec_mode="blocking", earliest_time="-1m")
    msgs = []
    if status not in (200, 201):
        return [], ["HTTP %s %s" % (status, body[:300])]
    sid = json.loads(body)["sid"]
    _, job = call("GET", "/servicesNS/-/acs_allowlist/search/jobs/" + sid, auth=auth)
    for m in json.loads(job)["entry"][0]["content"].get("messages", []) or []:
        msgs.append("%s: %s" % (m.get("type"), m.get("text")))
    _, res = call("GET", "/servicesNS/-/acs_allowlist/search/jobs/%s/results" % sid, auth=auth, count=0)
    data = json.loads(res) if res.strip() else {}
    for m in data.get("messages", []) or []:
        if m.get("type") in ("ERROR", "FATAL"):
            msgs.append("%s: %s" % (m.get("type"), m.get("text")))
    rows = data.get("results", [])
    errors = [m for m in msgs if m.startswith(("ERROR", "FATAL"))]
    return rows, errors


def steps(rows):
    return {r["step"]: r for r in rows}


def set_conf(**kv):
    os.makedirs(os.path.dirname(LOCAL_CONF), exist_ok=True)
    with open(LOCAL_CONF, "w") as fh:
        fh.write("[settings]\n" + "".join("%s = %s\n" % i for i in kv.items()))


def token_count():
    status, body = call("GET", "/services/authorization/tokens", count=0)
    return len(json.loads(body).get("entry", [])) if status == 200 else -1


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond), info))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  -> " + str(info)[:400]))


def scenario(fn):
    def run():
        try:
            fn()
        except Exception:  # noqa: BLE001
            check(fn.__name__ + " (crashed)", False, traceback.format_exc())
    run.__name__ = fn.__name__
    return run


# --------------------------------------------------------------------------- setup
def setup():
    sim = os.path.join(SPLUNK_HOME, "etc", "apps", "zz_cloud_sim", "default")
    os.makedirs(sim, exist_ok=True)
    with open(os.path.join(sim, "authorize.conf"), "w") as fh:
        fh.write("""[capability::acs_list_ip_allow_list]
[capability::edit_ip_allow_list]
[role_user]
edit_tokens_own = enabled
""")
    call("POST", "/services/apps/local/zz_cloud_sim/_reload")
    roles = {
        "acs_reader": {"imported_roles": "user",
                       "capabilities": ["acs_list_ip_allow_list", "edit_tokens_own"]},
        "no_tokens": {"capabilities": ["search", "acs_list_ip_allow_list"], "srchIndexesAllowed": "main"},
    }
    for role, props in roles.items():
        st, _ = call("GET", "/services/authorization/roles/" + role)
        path = "/services/authorization/roles" + ("/" + role if st == 200 else "")
        params = dict(props)
        if st != 200:
            params["name"] = role
        caps = params.pop("capabilities")
        query = parse.urlencode(dict(params, output_mode="json")) + "&" + "&".join(
            "capabilities=" + parse.quote(c) for c in caps)
        req = request.Request(SPLUNKD + path, data=query.encode(), method="POST")
        req.add_header("Authorization", "Basic " + b64encode(("%s:%s" % ADMIN).encode()).decode())
        request.urlopen(req, context=CTX).read()
    for name, (pw, role) in USERS.items():
        st, _ = call("POST", "/services/authentication/users", name=name, password=pw, roles=role)
        if st not in (200, 201):
            call("POST", "/services/authentication/users/" + parse.quote(name, safe=""),
                 password=pw, roles=role)
    call("POST", "/services/admin/token-auth/tokens_auth", disabled="false")
    set_conf(acs_base_url=MOCK)


# --------------------------------------------------------------------------- scenarios
@scenario
def happy_path_all_features():
    for feature in ["acs", "search-api", "hec", "s2s", "search-ui", "idm-ui", "idm-api"]:
        rows, msgs = search("alice", "| acstest stack=mystack feature=%s" % feature)
        s = steps(rows)
        check("acstest alice feature=%s summary PASS" % feature,
              s.get("summary", {}).get("status") == "PASS", (rows, msgs))
        check("acstest alice feature=%s token cleaned" % feature,
              s.get("token_delete", {}).get("status") == "PASS", s.get("token_delete"))


@scenario
def allowlist_ip_versions():
    for ipv, expect in (("4", {"IPv4"}), ("6", {"IPv6"}), ("both", {"IPv4", "IPv6"})):
        rows, msgs = search("alice", "| acsallowlist stack=mystack ip_version=%s" % ipv)
        got = {r["ip_version"] for r in rows}
        check("acsallowlist ip_version=%s" % ipv, got == expect and not msgs, (got, msgs))
    rows, _ = search("alice", "| acsallowlist stack=mystack feature=\"hec, s2s\" ip_version=4")
    check("acsallowlist feature list with spaces",
          sorted({r["feature"] for r in rows}) == ["hec", "s2s"], rows)
    rows, _ = search("alice", "| acsallowlist stack=mystack | stats count by status")
    check("acsallowlist pipes into stats", rows and all("count" in r for r in rows), rows)


@scenario
def per_user_context():
    rows, _ = search("bob", "| acstest stack=mystack feature=hec")
    s = steps(rows)
    check("bob: user_context WARN (missing capability)", s["user_context"]["status"] == "WARN", s["user_context"])
    check("bob: allowlist 403 FAIL", s["allowlist_v4:hec"]["status"] == "FAIL"
          and "403" in s["allowlist_v4:hec"]["hint"], s["allowlist_v4:hec"])
    check("bob: token still deleted", s["token_delete"]["status"] == "PASS", s.get("token_delete"))
    rows, _ = search("svc.acs@corp", "| acstest stack=mystack feature=hec")
    s = steps(rows)
    check("username with @ and . works end to end", s.get("summary", {}).get("status") == "PASS", rows)


@scenario
def no_edit_tokens_capability():
    rows, msgs = search("carol", "| acstest stack=mystack")
    s = steps(rows)
    check("carol (no edit_tokens_own): token_create FAIL with hint",
          s.get("token_create", {}).get("status") == "FAIL" and "edit_tokens_own" in s["token_create"]["hint"],
          (rows, msgs))
    rows, msgs = search("carol", "| acsallowlist stack=mystack")
    check("carol: acsallowlist returns a FAIL row, not a crash",
          rows and rows[0]["status"] == "FAIL" and "ephemeral token" in rows[0]["message"], (rows, msgs))


@scenario
def token_auth_disabled():
    call("POST", "/services/admin/token-auth/tokens_auth", disabled="true")
    try:
        time.sleep(1)
        rows, msgs = search("alice", "| acstest stack=mystack")
        s = steps(rows)
        check("token auth disabled: token_create FAIL", s.get("token_create", {}).get("status") == "FAIL",
              (rows, msgs))
        check("token auth disabled: later steps SKIP", s.get("acs_auth", {}).get("status") == "SKIP", rows)
    finally:
        call("POST", "/services/admin/token-auth/tokens_auth", disabled="false")
        time.sleep(1)


@scenario
def stack_resolution():
    rows, _ = search("alice", "| acstest")
    s = steps(rows)
    check("stack=auto on non-cloud host: FAIL with guidance",
          s["stack"]["status"] == "FAIL" and "set stack" in s["stack"]["detail"], s["stack"])
    set_conf(acs_base_url=MOCK, stack="mystack")
    try:
        rows, _ = search("alice", "| acstest")
        s = steps(rows)
        check("stack from acs_allowlist.conf", "acs_allowlist.conf" in s["stack"]["detail"]
              and s["summary"]["status"] == "PASS", s["stack"])
    finally:
        set_conf(acs_base_url=MOCK)
    rows, _ = search("alice", "| acstest stack=otherstack")
    s = steps(rows)
    check("wrong stack -> acs_auth 401 FAIL", s["acs_auth"]["status"] == "FAIL" and "401" in s["acs_auth"]["hint"],
          s["acs_auth"])
    rows, _ = search("alice", "| acstest stack=sh-i-0abc123.tenant1")
    s = steps(rows)
    check("dotted manual stack accepted and sent to ACS as-is",
          s["stack"]["status"] == "PASS" and "sh-i-0abc123.tenant1" in s["stack"]["detail"]
          and "sh-i-0abc123.tenant1" in s["acs_auth"]["detail"] + s["acs_auth"]["hint"], (s["stack"], s["acs_auth"]))
    rows, _ = search("alice", "| acsallowlist stack=otherstack")
    check("wrong stack -> acsallowlist single FAIL row", len(rows) == 1 and rows[0]["status"] == "FAIL", rows)


@scenario
def input_validation():
    rows, msgs = search("alice", "| acsallowlist stack=mystack ip_version=7")
    check("invalid ip_version rejected with message", not rows and any("ip_version" in m for m in msgs), (rows, msgs))
    rows, msgs = search("alice", "| acstest try_session_key=maybe")
    check("invalid boolean rejected", not rows and msgs, (rows, msgs))
    for bad in ("..", "../x", "a/b", "my stack", "x?y=1"):
        rows, msgs = search("alice", '| acstest stack="%s"' % bad)
        s = steps(rows)
        ok = (s.get("stack", {}).get("status") == "FAIL"
              and s.get("token_create", {}).get("status") == "SKIP")
        check("malicious/invalid stack %r rejected before any call" % bad, ok, (rows, msgs))
    rows, msgs = search("alice", '| acsallowlist stack=mystack feature="../status"')
    check("invalid feature rejected", rows and rows[0]["status"] == "FAIL" and "feature" in rows[0]["message"],
          (rows, msgs))


@scenario
def bad_config_values():
    set_conf(acs_base_url=MOCK, timeout="abc", token_ttl="+5m")
    try:
        rows, msgs = search("alice", "| acstest stack=mystack")
        check("non-numeric timeout in conf does not crash", steps(rows).get("summary", {}).get("status") == "PASS",
              (rows, msgs))
    finally:
        set_conf(acs_base_url=MOCK)
    set_conf(acs_base_url="not a url")
    try:
        rows, msgs = search("alice", "| acstest stack=mystack")
        s = steps(rows)
        check("invalid acs_base_url reported as config FAIL", rows and s.get("summary", {}).get("status") == "FAIL",
              (rows, msgs))
    finally:
        set_conf(acs_base_url=MOCK)


@scenario
def acs_unreachable():
    set_conf(acs_base_url="http://127.0.0.1:1")
    try:
        rows, msgs = search("alice", "| acstest stack=mystack")
        s = steps(rows)
        check("ACS unreachable: tls FAIL, token cleaned",
              s["tls"]["status"] == "FAIL" and s.get("token_delete", {}).get("status") == "PASS", rows)
        rows, msgs = search("alice", "| acsallowlist stack=mystack")
        check("ACS unreachable: acsallowlist FAIL rows, no crash", rows and all(r["status"] == "FAIL" for r in rows),
              (rows, msgs))
    finally:
        set_conf(acs_base_url=MOCK)


@scenario
def real_acs():
    set_conf()  # defaults -> https://admin.splunk.com
    try:
        rows, msgs = search("alice", "| acstest stack=mystack try_session_key=true")
        s = steps(rows)
        check("real ACS: dns PASS", s["dns"]["status"] == "PASS", s["dns"])
        check("real ACS: tls PASS (cert verified)", s["tls"]["status"] == "PASS", s["tls"])
        check("real ACS: 404 stack not found surfaced", "stack not found" in s["acs_auth"]["hint"], s["acs_auth"])
        check("real ACS: token deleted", s["token_delete"]["status"] == "PASS", s["token_delete"])
    finally:
        set_conf(acs_base_url=MOCK)


@scenario
def concurrency_and_token_leaks():
    before = token_count()

    def worker(user):
        # Splunk's default per-user quota is 3 concurrent searches; stay within it.
        return [search(user, "| acstest stack=mystack feature=hec") for _ in range(4)]

    users = ["alice", "alice", "bob", "bob", "svc.acs@corp", "svc.acs@corp"]
    with concurrent.futures.ThreadPoolExecutor(len(users)) as pool:
        results = [r for batch in pool.map(worker, users) for r in batch]
    bad = [(steps(r).get("token_delete"), m) for r, m in results
           if steps(r).get("token_delete", {}).get("status") != "PASS"]
    check("%d concurrent runs (6 threads, 3 users) all delete their token" % len(results), not bad, bad[:2])
    time.sleep(1)
    after = token_count()
    check("no leftover tokens after all scenarios (before=%s after=%s)" % (before, after), after == before)


@scenario
def no_python_errors_logged():
    rows, _ = search("admin", 'search index=_internal earliest=%d (source=*search.log* OR sourcetype=splunkd) '
                              '("acs_core" OR "acstest" OR "acsallowlist") (Traceback OR ERROR) '
                              '| stats count' % int(T_START))
    count = int(rows[0]["count"]) if rows else 0
    check("no Python tracebacks/errors for the app in _internal during this run", count == 0, count)


@scenario
def search_assistant_docs():
    st, body = call("GET", "/servicesNS/-/acs_allowlist/configs/conf-searchbnf/acstest-command")
    check("searchbnf for acstest is served", st == 200, st)
    st, body = call("GET", "/servicesNS/-/acs_allowlist/data/ui/views/acs_connectivity")
    check("dashboard acs_connectivity is served", st == 200, st)


def main():
    setup()
    t0 = time.time()
    for fn in [happy_path_all_features, allowlist_ip_versions, per_user_context, no_edit_tokens_capability,
               token_auth_disabled, stack_resolution, input_validation, bad_config_values, acs_unreachable,
               real_acs, concurrency_and_token_leaks, search_assistant_docs, no_python_errors_logged]:
        print("\n## " + fn.__name__)
        fn()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("\n%d/%d checks passed in %.0fs" % (passed, len(RESULTS), time.time() - t0))
    sys.exit(0 if passed == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
