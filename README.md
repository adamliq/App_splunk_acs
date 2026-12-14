# App_splunk_acs — ACS Allow List app for Splunk Cloud (Victoria)

A Splunk app (`acs_allowlist`) that, **as the logged-in user**:

* runs a step-by-step **connectivity test** from the search head to the
  Splunk Cloud Admin Config Service (ACS), and
* reads the stack's **IP allow lists** (IPv4 and IPv6) for every ACS feature.

There is no service account and no stored credential. Every ACS call is
authorised with a short-lived token that belongs to the user running the
search, so ACS applies *that user's* capabilities.

## How the user context works

```
Dashboard / search ──► | acstest  or  | acsallowlist      (custom search command, runs on the SH)
                           │  user's session key comes from the search itself
                           ▼
   POST /services/authorization/tokens  name=<you> expires_on=+5m   → JWT owned by you
                           │
                           ▼
   GET https://admin.splunk.com/<stack>/adminconfig/v2/access/<feature>/ipallowlists[-v6]
       Authorization: Bearer <your JWT>                            → ACS checks *your* capabilities
                           │
                           ▼
   DELETE /services/authorization/tokens/<you>?id=<jti>             → token removed straight away
```

The raw session key is never sent to ACS, unless you opt in to the
`try_session_key=true` diagnostic.

## Screenshots

Taken on Splunk Enterprise 10.0.0 with this app installed. Scenarios 1 to 3
use the mock ACS (`tests/mock_acs_server.py`), because a local Splunk can't
authenticate to a real Splunk Cloud stack. Scenario 4 calls the real
`admin.splunk.com`.

| | |
|---|---|
| **1. alice (has `acs_list_ip_allow_list`)**: every step passes | ![](docs/screenshots/1_connectivity_alice.png) |
| **2. bob (no ACS capability)**: same app, his own token, ACS returns 403 | ![](docs/screenshots/2_connectivity_bob.png) |
| **3. IP Allow Lists dashboard** (alice) | ![](docs/screenshots/3_allowlists_alice.png) |
| **4. Real `admin.splunk.com`**: DNS, TLS and token pass; the made-up stack `mystack` gets a real ACS `404 stack not found`; the raw session key isn't accepted | ![](docs/screenshots/4_connectivity_real_acs.png) |

Confirmed by the live run:
* `POST /services/authorization/tokens` returns the token `id`, and the JWT's
  `sub` is the calling user, which is how alice and bob get different results.
* Every token is deleted afterwards.
* Real ACS error bodies parse correctly (`404 stack not found`).
* ACS needs the JWT. A raw session key isn't enough.
* The TLS check honours `HTTPS_PROXY` (CONNECT tunnel), so it takes the same
  route as the real requests.

## What's in the app

| Item | Purpose |
|---|---|
| **ACS Connectivity Test** dashboard (default view) | "You" panel (roles and relevant capabilities), the step-by-step test table, and the allow list for a chosen feature. |
| **IP Allow Lists** dashboard | Every feature's subnets (IPv4/IPv6), with a count per feature. |
| `\| acstest [stack=] [feature=] [try_session_key=]` | Connectivity test command. |
| `\| acsallowlist [stack=] [feature=all\|a,b] [ip_version=4\|6\|both]` | Allow-list command, one row per subnet. |

### Connectivity test steps

| Step | Checks | Typical failure |
|---|---|---|
| `user_context` | `current-context`: who you are; whether you have `acs_list_ip_allow_list` and `edit_tokens_own` | WARN if a capability is missing |
| `stack` | Stack name from the argument, then `acs_allowlist.conf`, then the search head hostname | Can't detect it: set `stack=` |
| `dns` | Resolves `admin.splunk.com` | No DNS for the ACS host |
| `tls` | TCP 443 and TLS handshake with certificate verification | Outbound HTTPS blocked or intercepted |
| `token_create` | Creates the ephemeral JWT for you | Token auth disabled, or no `edit_tokens_own` |
| `acs_auth` | `GET /adminconfig/v2/status` with your JWT | 401: wrong stack. 403: missing capability, or egress IP not on the `acs` allow list |
| `allowlist_v4/v6:<feature>` | Reads the allow list | 403 / 404 |
| `session_key_direct` | *(opt-in)* tries ACS with the raw session key | INFO: shows whether the JWT step is needed |
| `token_delete` | Deletes the JWT | WARN: it expires after `token_ttl` anyway |
| `summary` | PASS or FAIL overall | |

## Requirements

* Splunk Cloud Platform (Victoria Experience) with Python 3.13 available
  (`python.required = 3.13`).
* **Token authentication enabled** (Settings → Tokens).
* Users need **`edit_tokens_own`** plus the ACS capability
  **`acs_list_ip_allow_list`**. `sc_admin` has both by default.
* The search head must be able to reach `admin.splunk.com:443`. If the `acs`
  allow list is restricted, the stack's own egress IPs must be on it.

## Install (Victoria, private app)

```bash
scripts/package.sh                                   # -> dist/acs_allowlist-<version>.spl
acs login                                            # or set STACK_TOKEN etc.
acs apps install private --acs-legal-ack Y --app-package release/acs_allowlist-1.0.4.spl
```

You can also upload it through Apps → Manage Apps → Upload App, which runs
AppInspect.

## Configuration (`acs_allowlist/default/acs_allowlist.conf`)

```ini
[settings]
acs_base_url = https://admin.splunk.com   # change for FedRAMP / GovCloud
stack =                                   # empty = server/info host minus .splunkcloud.com; dots allowed
token_ttl = +5m
timeout = 15
features = acs,search-api,hec,s2s,search-ui,idm-ui,idm-api
```

Settings are read from `default/` then `local/` on disk, so users don't need
REST permissions on the conf file. Search-head-cluster replication is enabled
in `server.conf`.

## Development and testing

```bash
python3 -m unittest discover -s tests -v   # 29 unit/protocol tests (fake splunkd + fake ACS)
scripts/package.sh                         # -> dist/acs_allowlist-<version>.spl
splunk-appinspect inspect dist/acs_allowlist-1.0.4.spl --mode precert \
    --included-tags cloud --included-tags private_victoria \
    --included-tags migration_victoria --included-tags splunk_appinspect \
    --included-tags packaging_standards
```

There are three test layers:

| Layer | What it covers |
|---|---|
| `tests/test_acs.py` (28 tests) | Core logic, input validation, configuration handling, proxy routing and credential masking. Also runs the real `acstest.py` / `acsallowlist.py` over Splunk's chunked protocol against fake splunkd and ACS servers. |
| `tests/live/run_live_tests.py` (53 checks) | Against a real Splunk Enterprise with the `.spl` installed. Covers every feature and IP version; per-user context (a permitted user, a user without the ACS capability, a user without `edit_tokens_own`, a username containing `@`); token auth disabled; stack resolution; malicious stack/feature input; bad config values; ACS unreachable; real `admin.splunk.com`; 24 concurrent runs; zero leftover tokens; no Python errors in `_internal`. See `tests/live/README.md`. |
| `tests/live/ui_check.js` | Both dashboards in a real browser: they load, run and render results, with no console errors from the app. |

Vendored libraries in `acs_allowlist/bin/lib`: `splunklib` 3.0.2 (without its
optional `ai` and unused `modularinput` packages) and `certifi` (CA bundle for
verifying ACS TLS).

### AppInspect (Splunk Cloud compliance)

Version 1.0.4, AppInspect 4.4.1 in `precert` mode with the `cloud`,
`private_victoria`, `migration_victoria`, `splunk_appinspect` and
`packaging_standards` tags: **0 failures, 0 errors, 99 passed, 3 warnings**.
The warnings come from Splunk's own SDK and are informational:

* `check_python_sdk_version`: "Splunk SDK for Python detected (version 3.0.2).
  No action required."
* `check_for_possible_threading`: `subprocess.Popen` in
  `splunklib/searchcommands/external_search_command.py`. The SDK always
  imports it, and this app never calls it.
* `check_for_python_script_existence`: a generic notice shown for any app
  that contains Python.

Splunk Cloud vets private apps with this same AppInspect engine when they're
uploaded or installed through ACS.

### Antivirus / heuristic scanning (e.g. Microsoft Defender)

Microsoft Defender can't run in the Linux build environment, so 1.0.3 was
checked with the closest available equivalents:

| Scan | Result |
|---|---|
| YARA: 29,077 rules from [Neo23x0 signature-base](https://github.com/Neo23x0/signature-base) and [Yara-Rules](https://github.com/Yara-Rules/rules) (`scripts/yara_scan.py`) | No malware or hack-tool rule matches. The only hits are generic tagging rules (file contains a URL, domain, IP or base64 text) and the retired `deprecated/Android_Metasploit.yar`, which matches any file containing the word `eval` (Splunk's `\| eval` command). |
| Heuristic audit (`scripts/heuristic_audit.py`) | No embedded binaries, symlinks, hidden files, setuid bits, high-entropy blobs, shell/PowerShell strings or persistence. The app's own code has no `exec`/`eval`, base64, raw socket I/O, process spawning or dynamic imports. Its only network code is `urllib` HTTPS to ACS with an `Authorization: Bearer` header. |
| Vendored Splunk SDK | `subprocess.Popen` in `splunklib/searchcommands/external_search_command.py`, which ships in many Splunkbase apps. This app never calls it. |

ClamAV couldn't download its signatures from the build environment, so it
wasn't run. For a definitive Defender verdict, scan the `.spl` on a Windows
machine (`MpCmdRun.exe -Scan -ScanType 3 -File <path>`). If it's flagged,
submit it as a false positive to the
[Microsoft Defender Security Intelligence portal](https://www.microsoft.com/en-us/wdsi/filesubmission).

## Caveats

* ACS hides a feature's **default** allow list until subnets are added, so
  "0 explicit subnets" means the feature default applies (open, except
  `search-api`, which defaults to closed).
* Auto-detection reads `entry[0].content.host` from
  `/services/server/info/server-info` and drops the trailing `.splunkcloud.com`:
  `sh-i-0fac111xxx742d92c.tenant1.splunkcloud.com` becomes
  `sh-i-0fac111xxx742d92c.tenant1`. A host outside `*.splunkcloud.com` fails
  with the host shown; set `stack` explicitly then. Manual stack values may
  contain dots (each dot-separated part must be a valid DNS label, so `..` and
  `/` are rejected).
* Not yet run against a *real* Splunk Cloud stack with valid credentials.
  The success JSON from `/status` and the exact 403 wording may differ, which
  only affects the detail and hint text.
