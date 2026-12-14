# Changelog

## 1.0.4
Stack detection.
* `stack=auto` now reads `host` from `/services/server/info/server-info` and
  drops the trailing `.splunkcloud.com`, keeping the rest:
  `sh-i-0fac111xxx742d92c.tenant1.splunkcloud.com` becomes
  `sh-i-0fac111xxx742d92c.tenant1`. (Before, only the label just before the
  domain was kept, and `host_fqdn` was checked first.)
* Manual stack values (search argument and `acs_allowlist.conf`) may contain
  dots. Every dot-separated part must still be a valid DNS label, so path
  tricks like `..`, `a..b` or `/` are rejected before any call.
* A host outside `*.splunkcloud.com` gives a FAIL that shows the host value.

## 1.0.3
Antivirus heuristic hardening (Microsoft Defender-style static heuristics).
* The TLS check no longer hand-builds a proxy `CONNECT` tunnel with raw socket
  `sendall`/`recv` and a base64 `Proxy-Authorization` header. It now makes an
  unauthenticated HTTPS `GET` of the ACS base URL with the standard library
  (`urllib`): same proxy handling, same certificate verification, same route
  as the real ACS calls.
* Removed the base64 JWT decoding fallback (splunkd always returns the token
  `id`). The app's own code now has no base64, raw socket I/O, process
  spawning, `exec`/`eval` or dynamic imports.
* The proxy shown in test output now masks credentials (`http://***@host:port`).
  Before, a proxy URL containing a password was displayed in full.
* Removed `certifi/tests` from the vendored libraries.
* Scans: 29,077 YARA rules (Neo23x0 signature-base, Yara-Rules), no malware
  rule matches; heuristic audit clean; AppInspect 0 failures.

## 1.0.2
AppInspect (Splunk Cloud compliance) pass.
* Removed the unused `splunklib.modularinput` package from the vendored SDK.
* App logo text now fits the 160x40 logo area.
* AppInspect 4.4.1 (`cloud`, `private_victoria`, `migration_victoria`,
  `splunk_appinspect`, `packaging_standards`): 0 failures, 0 errors.

## 1.0.1
Fixes from extensive live testing on Splunk Enterprise 10.0.0.
* **Token leak for usernames containing `@`** (e.g. `user@corp`, common with
  SSO). The token DELETE path was URL-encoded twice (`%2540`), so splunkd
  refused the delete with 403 and every run leaked a token. The splunkd
  adapter now encodes the path exactly once.
* **Input validation:** `stack` must be a DNS label and `feature` a lowercase
  slug, checked before any token is created or ACS is called. This blocks
  path injection such as `stack=..`, `a/b` or `x?y=1`, and
  `feature=../status`.
* **Configuration check:** a new `config` step validates `acs_base_url`
  (scheme, host, port), `timeout` (1-120 s) and `token_ttl` (`+<n>[smhd]`).
  Invalid values give a clear FAIL or WARN instead of crashing the search.
* Unexpected URL errors from the ACS client are reported, not raised.
* Added app icons and logo (Splunk Web requested a missing `appLogo.png`).
* Packages are now built as `.spl`.

## 1.0.0
First version: `| acstest`, `| acsallowlist`, the ACS Connectivity Test and
IP Allow Lists dashboards, per-user ephemeral tokens.
