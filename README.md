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
scripts/package.sh                                   # -> dist/acs_allowlist-1.0.0.tgz
acs login                                            # or set STACK_TOKEN etc.
acs apps install private --acs-legal-ack Y --app-package dist/acs_allowlist-1.0.0.tgz
```

You can also upload it through Apps → Manage Apps → Upload App, which runs
AppInspect.

## Configuration (`acs_allowlist/default/acs_allowlist.conf`)

```ini
[settings]
acs_base_url = https://admin.splunk.com   # change for FedRAMP / GovCloud
stack =                                   # empty = auto-detect from SH hostname
token_ttl = +5m
timeout = 15
features = acs,search-api,hec,s2s,search-ui,idm-ui,idm-api
```

Settings are read from `default/` then `local/` on disk, so users don't need
REST permissions on the conf file. Search-head-cluster replication is enabled
in `server.conf`.

## Development

```bash
python3 -m unittest discover -s tests -v   # 21 tests: core logic and the real commands over the chunked protocol
scripts/package.sh                         # build tarball
splunk-appinspect inspect dist/acs_allowlist-1.0.0.tgz --mode precert \
    --included-tags cloud --included-tags private_victoria
```

The tests run fake splunkd and ACS HTTP servers. The protocol tests run
`acstest.py` and `acsallowlist.py` exactly as Splunk does (chunked v2 protocol,
splunklib authenticating with the session key), so the whole user-context flow
is covered.

Vendored libraries live in `acs_allowlist/bin/lib`: `splunklib` 3.0.2 (without
its optional `ai` package) and `certifi` (CA bundle for verifying ACS TLS).

AppInspect (cloud and private_victoria tags) reports 0 failures. Its 3
warnings are informational and come from the vendored SDK.

## Caveats

* ACS hides a feature's **default** allow list until subnets are added, so
  "0 explicit subnets" means the feature default applies (open, except
  `search-api`, which defaults to closed).
* Auto-detecting the stack parses `*.<stack>.splunkcloud.com` from
  `server/info`. On premium search heads (ES/ITSI) set `stack` explicitly.
* Not yet run against a *real* Splunk Cloud stack with valid credentials.
  The success JSON from `/status` and the exact 403 wording may differ, which
  only affects the detail and hint text.
