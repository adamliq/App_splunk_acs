"""
Core logic for the ACS Allow List app.

Everything here runs *as the user who ran the search*:

  1. The search command gives us the user's splunkd session key.
  2. With it we create a short-lived JWT owned by that same user
     (POST /services/authorization/tokens).
  3. That JWT is used as the Bearer token against the Admin Config Service
     (https://admin.splunk.com/<stack>/adminconfig/v2/...), so ACS evaluates
     the user's own capabilities (e.g. acs_list_ip_allow_list).
  4. The token is deleted again as soon as we are done.

This module has no Splunk imports so it can be unit tested on its own.
splunkd access goes through a small adapter object exposing
``request(method, path, params) -> (status, body_text)``.
"""

import configparser
import json
import os
import re
import socket
import ssl
import time
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

APP_NAME = "acs_allowlist"
TOKEN_AUDIENCE = "acs_allowlist app - ephemeral ACS token"

FEATURES = ["acs", "search-api", "hec", "s2s", "search-ui", "idm-ui", "idm-api"]
IPV4_ONLY_FEATURES = {"acs"}

DEFAULT_SETTINGS = {
    "acs_base_url": "https://admin.splunk.com",
    "stack": "",
    "token_ttl": "+5m",
    "timeout": "15",
    "features": ",".join(FEATURES),
}

PASS, FAIL, WARN, SKIP, INFO = "PASS", "FAIL", "WARN", "SKIP", "INFO"


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
def load_settings(app_dir=None):
    """Read [settings] from default/ then local/ acs_allowlist.conf on disk.

    Reading from disk avoids needing any REST permissions on the conf object.
    """
    if app_dir is None:
        app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    settings = dict(DEFAULT_SETTINGS)
    for layer in ("default", "local"):
        path = os.path.join(app_dir, layer, APP_NAME + ".conf")
        if not os.path.isfile(path):
            continue
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read(path)
        except configparser.Error:
            continue
        if parser.has_section("settings"):
            for key, value in parser.items("settings"):
                settings[key] = value.strip()
    return settings


# Stack names are DNS labels; feature names are short lowercase slugs. Anything else is
# rejected before it can be placed in an ACS URL (e.g. "..", "a/b", "x?y=1").
# One DNS label; a stack name is one or more labels joined by dots
# (for example sh-i-0fac111xxx742d92c.tenant1). Empty labels ("..") never match,
# so a stack name cannot climb out of the ACS URL path.
_STACK_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FEATURE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?$")
_TTL_RE = re.compile(r"^\+\d{1,4}[smhd]$")


def valid_stack(name):
    if not name or len(name) > 253:
        return False
    return all(_STACK_LABEL_RE.match(label) for label in name.split("."))


def valid_feature(name):
    return bool(name) and bool(_FEATURE_NAME_RE.match(name))


def feature_list(settings, requested):
    requested = (requested or "").strip()
    if not requested or requested.lower() in ("all", "*"):
        names = [f.strip() for f in settings.get("features", "").split(",") if f.strip()]
        return names or list(FEATURES)
    return [f.strip() for f in requested.split(",") if f.strip()]


def normalize_settings(settings):
    """Validate settings. Returns (clean_settings, problems) where problems is a list of
    (level, message); level FAIL means ACS cannot be called with this configuration."""
    clean = dict(DEFAULT_SETTINGS)
    clean.update({k: v for k, v in settings.items() if v is not None})
    problems = []

    base = (clean.get("acs_base_url") or "").strip().rstrip("/")
    parsed = urlparse.urlparse(base)
    try:
        port_ok = parsed.port is None or 0 < parsed.port < 65536
    except ValueError:
        port_ok = False
    if parsed.scheme not in ("https", "http") or not parsed.hostname or not port_ok:
        problems.append((FAIL, "acs_base_url %r is not a valid http(s) URL" % base))
    elif parsed.scheme == "http":
        problems.append((WARN, "acs_base_url uses plain HTTP (test/mock only)"))
    clean["acs_base_url"] = base

    try:
        timeout = float(clean.get("timeout"))
        if not 1 <= timeout <= 120:
            raise ValueError
    except (TypeError, ValueError):
        problems.append((WARN, "timeout %r invalid (1-120 seconds); using 15" % clean.get("timeout")))
        timeout = 15.0
    clean["timeout"] = timeout

    ttl = (clean.get("token_ttl") or "").strip()
    if not _TTL_RE.match(ttl):
        problems.append((WARN, "token_ttl %r invalid (e.g. +5m); using +5m" % ttl))
        ttl = "+5m"
    clean["token_ttl"] = ttl

    bad = [f for f in feature_list(clean, "all") if not valid_feature(f)]
    if bad:
        problems.append((WARN, "ignoring invalid feature names in config: %s" % ", ".join(bad)))
        clean["features"] = ",".join(f for f in feature_list(clean, "all") if valid_feature(f))
    return clean, problems


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def error_text(body):
    """Pull a human readable message out of a splunkd or ACS error body."""
    data = _json(body) if isinstance(body, str) else body
    if isinstance(data, dict):
        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs:
            return "; ".join(str(m.get("text", m)) for m in msgs if m)
        for key in ("message", "error", "detail", "code"):
            if data.get(key):
                return str(data[key])
    text = (body if isinstance(body, str) else json.dumps(body)) or ""
    text = re.sub(r"\s+", " ", text).strip()
    return text[:300]


def _first_entry_content(body):
    data = _json(body)
    try:
        return data["entry"][0]["content"] or {}
    except (TypeError, KeyError, IndexError):
        return {}


def short_id(token_id):
    token_id = str(token_id or "")
    return token_id if len(token_id) <= 12 else token_id[:12] + "..."


def _ms(started):
    return int(round((time.time() - started) * 1000))


def ssl_context():
    try:
        import certifi  # vendored in bin/lib

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def https_proxy_for(host):
    """The HTTPS proxy urllib will use for host (from *_proxy env vars), credentials
    masked, for display only. urllib itself does the proxying."""
    try:
        if urlrequest.proxy_bypass(host):
            return None
    except Exception:  # noqa: BLE001
        pass
    proxy = urlrequest.getproxies().get("https")
    if not proxy:
        return None
    p = urlparse.urlparse(proxy if "://" in proxy else "http://" + proxy)
    return "%s://%s%s" % (p.scheme, "***@" if p.username else "", p.hostname + (":%d" % p.port if p.port else ""))


def probe_https(base_url, timeout):
    """Unauthenticated GET of the ACS base URL with the same urllib/TLS/proxy stack as
    the real calls. Any HTTP status proves DNS, the route, and certificate validation.
    Returns the status; raises ssl.SSLError or OSError on failure."""
    req = urlrequest.Request(base_url.rstrip("/") + "/", headers={"User-Agent": APP_NAME}, method="GET")
    kwargs = {"timeout": timeout}
    if base_url.startswith("https://"):
        kwargs["context"] = ssl_context()
    try:
        with urlrequest.urlopen(req, **kwargs) as resp:
            return resp.getcode()
    except urlerror.HTTPError as err:
        return err.code
    except urlerror.URLError as err:
        if isinstance(err.reason, ssl.SSLError):
            raise err.reason
        raise OSError(str(err.reason))


# --------------------------------------------------------------------------- #
# Identity / stack
# --------------------------------------------------------------------------- #
def current_context(splunkd):
    status, body = splunkd.request(
        "GET", "/services/authentication/current-context", {"output_mode": "json"}
    )
    if status != 200:
        raise SplunkdError(status, error_text(body))
    content = _first_entry_content(body)
    caps = content.get("capabilities") or []
    roles = content.get("roles") or []
    if isinstance(caps, str):
        caps = [caps]
    if isinstance(roles, str):
        roles = [roles]
    return {"username": content.get("username"), "roles": roles, "capabilities": caps}


_CLOUD_SUFFIXES = (".splunkcloud.com", ".splunkcloudgc.com")
SERVER_INFO_PATH = "/services/server/info/server-info"


def stack_from_hostname(hostname):
    """server/info host -> stack: drop the .splunkcloud.com suffix and keep the rest.

    sh-i-0fac111xxx742d92c.tenant1.splunkcloud.com -> sh-i-0fac111xxx742d92c.tenant1
    Returns None for hosts outside Splunk Cloud or with an invalid remainder.
    """
    if not hostname:
        return None
    host = hostname.strip().rstrip(".").lower()
    for suffix in _CLOUD_SUFFIXES:
        if host.endswith(suffix):
            stack = host[: -len(suffix)]
            return stack if valid_stack(stack) else None
    return None


def resolve_stack(explicit, settings, splunkd):
    """Return (stack, source). stack is None if it could not be determined."""
    if explicit and explicit.strip().lower() not in ("auto", "*", ""):
        if not valid_stack(explicit.strip()):
            return None, ("invalid stack name %r (letters, digits, hyphens and dots; "
                          "no empty parts)" % explicit)
        return explicit.strip(), "search argument"
    if settings.get("stack"):
        if not valid_stack(settings["stack"]):
            return None, "invalid stack name %r in acs_allowlist.conf" % settings["stack"]
        return settings["stack"], "acs_allowlist.conf"
    status, body = splunkd.request("GET", SERVER_INFO_PATH, {"output_mode": "json"})
    if status == 200:
        host = _first_entry_content(body).get("host")
        stack = stack_from_hostname(host)
        if stack:
            return stack, "auto-detected from server/info host=%s" % host
        if host:
            return None, ("could not auto-detect: server/info host=%s is not a *.splunkcloud.com "
                          "host; set stack=<name> or [settings] stack in acs_allowlist.conf" % host)
    return None, "could not auto-detect; set stack=<name> or [settings] stack in acs_allowlist.conf"


# --------------------------------------------------------------------------- #
# Ephemeral token
# --------------------------------------------------------------------------- #
class _Skip(Exception):
    """Internal: a step is skipped because a prerequisite failed."""


class SplunkdError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, "HTTP %s: %s" % (status, message))
        self.status = status
        self.message = message


class EphemeralToken(object):
    """A short-lived JWT owned by the calling user. Use as a context manager."""

    def __init__(self, splunkd, username, ttl="+5m"):
        self.splunkd = splunkd
        self.username = username
        self.ttl = ttl
        self.token = None
        self.token_id = None

    def create(self):
        status, body = self.splunkd.request(
            "POST",
            "/services/authorization/tokens",
            {
                "name": self.username,
                "audience": TOKEN_AUDIENCE,
                "expires_on": self.ttl,
                "output_mode": "json",
            },
        )
        if status not in (200, 201):
            raise SplunkdError(status, error_text(body))
        content = _first_entry_content(body)
        self.token = content.get("token")
        if not self.token:
            raise SplunkdError(status, "token endpoint returned no token")
        self.token_id = content.get("id")
        return self.token

    def delete(self):
        """Returns (ok, message)."""
        if not self.token_id:
            return False, "token id unknown; it will expire after %s" % self.ttl
        status, body = self.splunkd.request(
            "DELETE",
            # Raw username: the splunkd adapter encodes the path. Pre-quoting here
            # double-encodes names such as "user@corp" and targets another user's tokens.
            "/services/authorization/tokens/" + self.username,
            {"id": self.token_id, "output_mode": "json"},
        )
        if status in (200, 204):
            return True, "deleted token id %s" % short_id(self.token_id)
        return False, "HTTP %s: %s (token expires after %s)" % (status, error_text(body), self.ttl)

    def __enter__(self):
        self.create()
        return self

    def __exit__(self, *exc):
        try:
            self.delete()
        except Exception:  # noqa: BLE001 - never mask the original error
            pass
        return False


# --------------------------------------------------------------------------- #
# ACS client
# --------------------------------------------------------------------------- #
class AcsUnreachable(Exception):
    pass


class AcsClient(object):
    def __init__(self, base_url, stack, bearer, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.stack = stack
        self.bearer = bearer
        self.timeout = float(timeout)

    def url(self, path):
        return "%s/%s/adminconfig/v2/%s" % (
            self.base_url,
            urlparse.quote(self.stack, safe=""),
            path.lstrip("/"),
        )

    def get(self, path):
        """Returns (status, parsed_json_or_text). Raises AcsUnreachable on network errors."""
        req = urlrequest.Request(
            self.url(path),
            headers={
                "Authorization": "Bearer " + self.bearer,
                "Accept": "application/json",
                "User-Agent": APP_NAME,
            },
            method="GET",
        )
        kwargs = {"timeout": self.timeout}
        if self.base_url.startswith("https://"):
            kwargs["context"] = ssl_context()
        try:
            resp = urlrequest.urlopen(req, **kwargs)
            status, raw = resp.getcode(), resp.read()
        except urlerror.HTTPError as err:
            status, raw = err.code, err.read()
        except (urlerror.URLError, socket.error, ssl.SSLError, ValueError) as err:
            raise AcsUnreachable(str(getattr(err, "reason", err)))
        text = raw.decode("utf-8", "replace")
        data = _json(text)
        return status, (data if data is not None else text)

    def allowlist(self, feature, ip_version=4):
        suffix = "ipallowlists-v6" if str(ip_version) == "6" else "ipallowlists"
        return self.get("access/%s/%s" % (urlparse.quote(feature, safe=""), suffix))


def explain_acs_status(status, body):
    """Map an ACS HTTP status to (result, hint)."""
    msg = error_text(body).rstrip(" .")
    if status == 200:
        return PASS, ""
    if status == 401:
        return FAIL, "ACS rejected the token (401): %s. Check the stack name matches this deployment." % msg
    if status == 403:
        # Drop capability-like identifiers (acs_list_ip_allow_list) before looking for IP wording.
        low = re.sub(r"\b\w+_\w+\b", " ", msg.lower())
        if re.search(r"\b(ip address|source ip|client ip|ip allow ?list|allowlist|allow list|not allowed from)\b", low):
            return FAIL, (
                "ACS refused the source IP (403): %s. Add this search head's egress IP "
                "to the 'acs' allow list, or remove the acs restriction." % msg
            )
        return FAIL, (
            "Forbidden (403): %s. Your role probably lacks the ACS capability "
            "(e.g. acs_list_ip_allow_list), or the source IP is not on the 'acs' allow list." % msg
        )
    if status == 404:
        return FAIL, "Not found (404): %s. Check the stack name and feature." % msg
    if status == 429:
        return WARN, "Rate limited by ACS (429): %s" % msg
    return FAIL, "HTTP %s: %s" % (status, msg)


def subnets_of(body):
    if isinstance(body, dict):
        subnets = body.get("subnets")
        if isinstance(subnets, list):
            return [str(s) for s in subnets]
    return []


# --------------------------------------------------------------------------- #
# Connectivity test
# --------------------------------------------------------------------------- #
def run_connectivity_test(
    splunkd,
    username,
    settings,
    stack_arg=None,
    feature="search-api",
    session_key=None,
    try_session_key=False,
):
    """Run every check in order and return a list of result rows."""
    rows = []

    def add(step, status, detail, started=None, hint=""):
        rows.append(
            {
                "step_no": len(rows) + 1,
                "step": step,
                "status": status,
                "detail": detail,
                "hint": hint,
                "duration_ms": _ms(started) if started else 0,
            }
        )

    # 0. Configuration -------------------------------------------------------
    started = time.time()
    settings, problems = normalize_settings(settings)
    config_ok = not any(level == FAIL for level, _ in problems)
    if problems:
        worst = FAIL if not config_ok else WARN
        add("config", worst, "; ".join(msg for _, msg in problems), started,
            "Fix [settings] in acs_allowlist.conf (local/ overrides default/).")
    else:
        add("config", PASS, "acs_base_url=%s timeout=%ss token_ttl=%s" % (
            settings["acs_base_url"], int(settings["timeout"]), settings["token_ttl"]), started)
    base_url = settings["acs_base_url"]
    timeout = settings["timeout"]
    parsed = urlparse.urlparse(base_url)
    acs_host = parsed.hostname or "admin.splunk.com"
    acs_port = (parsed.port if config_ok else None) or (443 if parsed.scheme == "https" else 80)
    feature_ok = valid_feature(feature)

    # 1. Who am I -------------------------------------------------------------
    started = time.time()
    try:
        ctx = current_context(splunkd)
        caps = set(ctx["capabilities"])
        username = ctx["username"] or username
        missing = [c for c in ("acs_list_ip_allow_list", "edit_tokens_own") if c not in caps]
        detail = "user=%s roles=%s" % (username, ",".join(ctx["roles"]))
        if missing:
            add("user_context", WARN, detail + " missing=" + ",".join(missing), started,
                "ACS calls are evaluated against these capabilities; expect 403s / token errors.")
        else:
            add("user_context", PASS, detail + " has acs_list_ip_allow_list, edit_tokens_own", started)
    except SplunkdError as err:
        add("user_context", FAIL, str(err), started, "Could not read current-context from splunkd.")

    # 2. Stack ----------------------------------------------------------------
    started = time.time()
    stack, source = resolve_stack(stack_arg, settings, splunkd)
    if stack:
        add("stack", PASS if "auto-detected" not in source else INFO,
            "stack=%s (%s)" % (stack, source), started)
    else:
        add("stack", FAIL, source, started)

    if not feature_ok:
        add("feature", FAIL, "invalid feature name %r" % feature, time.time(),
            "Use one of: " + ", ".join(FEATURES))

    # 3. DNS ------------------------------------------------------------------
    started = time.time()
    dns_ok = False
    try:
        if not config_ok:
            raise _Skip("invalid configuration")
        addrs = sorted({a[4][0] for a in socket.getaddrinfo(acs_host, acs_port, 0, socket.SOCK_STREAM)})
        dns_ok = True
        add("dns", PASS, "%s -> %s" % (acs_host, ", ".join(addrs[:6])), started)
    except _Skip as why:
        add("dns", SKIP, str(why), started)
    except socket.gaierror as err:
        add("dns", FAIL, "%s: %s" % (acs_host, err), started,
            "The search head cannot resolve the ACS host.")

    # 4. HTTPS route + certificate -------------------------------------------
    started = time.time()
    if not dns_ok:
        add("tls", SKIP, "DNS failed" if config_ok else "invalid configuration", started)
    else:
        proxy = https_proxy_for(acs_host) if parsed.scheme == "https" else None
        via = " via proxy %s" % proxy if proxy else ""
        try:
            status = probe_https(base_url, timeout)
            if parsed.scheme == "https":
                add("tls", PASS, "GET %s/ -> HTTP %s, certificate verified%s" % (base_url, status, via), started)
            else:
                add("tls", WARN, "GET %s/ -> HTTP %s (plain HTTP, test mode)" % (base_url, status), started)
        except ssl.SSLError as err:
            add("tls", FAIL, "TLS verification failed%s: %s" % (via, err), started,
                "A proxy or TLS inspection may be intercepting outbound HTTPS.")
        except (socket.timeout, OSError) as err:
            add("tls", FAIL, "HTTPS to %s%s failed: %s" % (acs_host, via, err), started,
                "Outbound 443 from the search head to ACS is blocked.")

    # 5. Ephemeral token ------------------------------------------------------
    started = time.time()
    token = EphemeralToken(splunkd, username, settings["token_ttl"])
    token_ok = False
    try:
        if not (stack and config_ok):
            raise _Skip("stack or configuration invalid")
        token.create()
        token_ok = True
        add("token_create", PASS, "created JWT for %s, id=%s, expires %s" % (
            username, short_id(token.token_id), token.ttl), started)
    except _Skip as why:
        add("token_create", SKIP, str(why), started)
    except SplunkdError as err:
        hint = "Is token authentication enabled (Settings > Tokens)? Does your role have edit_tokens_own?"
        add("token_create", FAIL, str(err), started, hint)

    try:
        # 6. ACS status / auth ------------------------------------------------
        acs = AcsClient(base_url, stack or "", token.token or "", timeout)
        reachable = token_ok and stack and dns_ok
        started = time.time()
        if not reachable:
            add("acs_auth", SKIP, "prerequisite failed", started)
        else:
            try:
                status, body = acs.get("status")
                result, hint = explain_acs_status(status, body)
                detail = "GET %s -> HTTP %s" % (acs.url("status"), status)
                if status == 200 and isinstance(body, dict):
                    detail += " " + json.dumps(body)[:200]
                add("acs_auth", result, detail, started, hint)
            except AcsUnreachable as err:
                reachable = False
                add("acs_auth", FAIL, str(err), started, "Network error talking to ACS.")

        # 7/8. Allow lists for the chosen feature ----------------------------
        for version in (4, 6):
            step = "allowlist_v%s:%s" % (version, feature)
            started = time.time()
            if version == 6 and feature in IPV4_ONLY_FEATURES:
                add(step, SKIP, "feature %s is IPv4 only" % feature, started)
                continue
            if not reachable or not feature_ok:
                add(step, SKIP, "prerequisite failed" if feature_ok else "invalid feature", started)
                continue
            try:
                status, body = acs.allowlist(feature, version)
                result, hint = explain_acs_status(status, body)
                if status == 200:
                    subnets = subnets_of(body)
                    detail = "%d subnet(s): %s" % (len(subnets), ", ".join(subnets[:10]))
                    if not subnets:
                        detail = "0 explicit subnets (feature default applies)"
                else:
                    detail = "HTTP %s" % status
                add(step, result, detail, started, hint)
            except AcsUnreachable as err:
                add(step, FAIL, str(err), started)

        # 9. Optional: raw session key against ACS ----------------------------
        started = time.time()
        if try_session_key and session_key and reachable:
            try:
                status, body = AcsClient(base_url, stack, session_key, timeout).get("status")
                add("session_key_direct", INFO if status != 200 else PASS,
                    "ACS with raw session key -> HTTP %s %s" % (status, error_text(body)[:150]),
                    started,
                    "PASS means ACS accepts splunkd session keys directly." if status == 200
                    else "ACS does not accept the session key directly; the ephemeral JWT is required.")
            except AcsUnreachable as err:
                add("session_key_direct", FAIL, str(err), started)
    finally:
        # 10. Cleanup ---------------------------------------------------------
        if token_ok:
            started = time.time()
            ok, msg = token.delete()
            add("token_delete", PASS if ok else WARN, msg, started)

    failed = [r["step"] for r in rows if r["status"] == FAIL]
    add("summary", FAIL if failed else PASS,
        ("failed: " + ", ".join(failed)) if failed else
        "user %s can reach ACS for stack %s" % (username, stack))
    return rows


# --------------------------------------------------------------------------- #
# Allow list retrieval
# --------------------------------------------------------------------------- #
def fetch_allowlists(splunkd, username, settings, stack_arg=None, features="all", ip_version="both"):
    """Yield one row per subnet (or one row per empty/failed list)."""
    settings, problems = normalize_settings(settings)
    fatal = [msg for level, msg in problems if level == FAIL]
    if fatal:
        yield {"feature": "", "ip_version": "", "subnet": "", "status": FAIL,
               "message": "configuration error: " + "; ".join(fatal)}
        return
    stack, source = resolve_stack(stack_arg, settings, splunkd)
    if not stack:
        yield {"feature": "", "ip_version": "", "subnet": "", "status": FAIL, "message": source}
        return
    names = feature_list(settings, features)
    invalid = [f for f in names if not valid_feature(f)]
    if invalid:
        yield {"stack": stack, "feature": ",".join(invalid), "ip_version": "", "subnet": "",
               "status": FAIL, "message": "invalid feature name(s); use: " + ", ".join(FEATURES)}
        return
    versions = {"4": [4], "6": [6]}.get(str(ip_version), [4, 6])
    with EphemeralToken(splunkd, username, settings["token_ttl"]) as token:
        acs = AcsClient(settings["acs_base_url"], stack, token.token, settings["timeout"])
        for feature in names:
            for version in versions:
                if version == 6 and feature in IPV4_ONLY_FEATURES:
                    continue
                base = {"stack": stack, "feature": feature, "ip_version": "IPv%d" % version}
                try:
                    status, body = acs.allowlist(feature, version)
                except AcsUnreachable as err:
                    yield dict(base, subnet="", status=FAIL, message=str(err))
                    continue
                if status != 200:
                    result, hint = explain_acs_status(status, body)
                    if status == 401 or (status == 404 and "stack" in error_text(body).lower()):
                        # Stack- or token-level problem: every other call would fail the same way.
                        yield dict(base, feature="*", ip_version="*", subnet="", status=result,
                                   message=hint + " (stopped; applies to all features)")
                        return
                    yield dict(base, subnet="", status=result, message=hint)
                    continue
                subnets = subnets_of(body)
                if not subnets:
                    yield dict(base, subnet="", status=INFO,
                               message="no explicit subnets (feature default applies)")
                for subnet in subnets:
                    yield dict(base, subnet=subnet, status=PASS, message="")
