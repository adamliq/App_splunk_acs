// Browser check of both dashboards: loads, runs, renders results, no console errors.
// Usage: node tests/live/ui_check.js   (Splunk Web on :8000, user alice from run_live_tests.py)
const { chromium } = require('playwright');
const BASE = process.env.SPLUNK_WEB || 'http://127.0.0.1:8000';
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = [];
  p.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  p.on('pageerror', e => errors.push(String(e)));
  await p.goto(BASE + '/en-US/account/login');
  await p.fill('#username', 'alice'); await p.fill('#password', 'Alice123!pw');
  await p.click('input[type=submit]'); await p.waitForLoadState('networkidle');
  // Let Splunk's landing page finish loading user preferences; leaving early aborts that
  // request and logs "failed to load preferences" (not caused by this app).
  await p.waitForTimeout(3000);
  errors.length = 0;
  let failed = 0;
  const check = (name, ok, info) => { console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : ' -> ' + info)); if (!ok) failed++; };

  await p.goto(BASE + '/en-US/app/acs_allowlist/acs_connectivity?form.stack=mystack&form.feature=hec');
  await p.waitForTimeout(3000);
  await p.click('button#submit, .fieldset .btn-primary');
  await p.waitForFunction(() => document.body.innerText.includes('summary'), null, { timeout: 60000 }).catch(() => {});
  const t1 = await p.innerText('body');
  check('connectivity: You panel rendered', t1.includes('acs_reader') && !t1.includes('waiting for input'), 'missing');
  check('connectivity: summary row present', /summary\s+PASS/.test(t1), 'no summary PASS');
  check('connectivity: allow list rows', t1.includes('192.0.2.0/24'), 'no subnets');

  await p.goto(BASE + '/en-US/app/acs_allowlist/acs_allowlists?form.stack=mystack');
  await p.waitForFunction(() => document.body.innerText.includes('2001:db8:2::/48'), null, { timeout: 60000 }).catch(() => {});
  const t2 = await p.innerText('body');
  check('allowlists: subnets rendered', t2.includes('2001:db8:2::/48') && t2.includes('198.51.100.10/32'), 'missing');
  check('allowlists: per-feature table not paginated', !t2.includes('Next »'), 'paginated');

  // 404s for dmc-conf / telemetry are Splunk platform requests a non-admin user may not read.
  const real = errors.filter(e => !/favicon|ERR_BLOCKED|404 \(Not Found\)/.test(e));
  check('no browser console errors', real.length === 0, JSON.stringify(real.slice(0, 3)));
  await b.close();
  console.log(failed ? failed + ' UI check(s) failed' : 'all UI checks passed');
  process.exit(failed ? 1 : 0);
})();
