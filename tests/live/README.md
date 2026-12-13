# Live tests

Run against a real Splunk Enterprise with the packaged `.spl` installed. They
need admin access, so use a throwaway test instance only.

```bash
# 1. Splunk Enterprise running locally (https://127.0.0.1:8089, web on :8000)
splunk install app dist/acs_allowlist-<version>.spl -update 1 -auth admin:<pw>

# 2. Mock ACS that refuses user "bob" (simulates a missing ACS capability)
python3 tests/mock_acs_server.py --port 8765 --stack mystack --deny-user bob &

# 3. Search-level checks: creates roles/users, then runs 52 checks
SPLUNK_ADMIN_PW=<pw> python3 tests/live/run_live_tests.py

# 4. Browser checks of both dashboards (Playwright)
node tests/live/ui_check.js
```

`run_live_tests.py` creates test roles (`acs_reader`, `no_tokens`), test users
(`alice`, `bob`, `carol`, `svc.acs@corp`), and an app `zz_cloud_sim` that
declares the Cloud-only capabilities `acs_list_ip_allow_list` and
`edit_ip_allow_list`. It points the app at the mock through
`local/acs_allowlist.conf`. The `real_acs` scenario temporarily uses the real
`https://admin.splunk.com`.
