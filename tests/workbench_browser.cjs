// Run from a checkout after `cargo build --locked`:
//   node tests/workbench_browser.cjs
// Requires openssl on PATH for the loopback HTTPS certificate.
// Run npm ci in ui/ and set CHROMIUM_PATH to a Chromium executable.
// PLAYWRIGHT_PATH can point to an absolute path to the playwright-core module.
// RUSTSCOPE_BIN can override the default target/debug executable.
const assert = require('node:assert/strict');
const {execFile, spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const {promisify} = require('node:util');
const {chromium} = require(process.env.PLAYWRIGHT_PATH || '../ui/node_modules/playwright-core');

const root = path.resolve(__dirname, '..');
const executable = process.env.RUSTSCOPE_BIN || path.join(root, 'target', 'debug',
  process.platform === 'win32' ? 'rustscope.exe' : 'rustscope');
const fixture = build => path.join(root, 'examples', `release-${build}.json`);
const checkId = 'A02-02/accounts-https';
const timeout = 15_000;
const run = promisify(execFile);

function serverUrl(server) {
  return new Promise((resolve, reject) => {
    let pending = '';
    let errors = '';
    const timer = setTimeout(() => reject(new Error(`Workbench startup timed out. ${errors}`)), timeout);
    const settle = (callback, value) => {
      clearTimeout(timer);
      callback(value);
    };
    server.stderr.setEncoding('utf8').on('data', chunk => { errors = (errors + chunk).slice(-4_096); });
    server.once('error', error => settle(reject, error));
    server.once('close', code => settle(reject, new Error(`Workbench exited (${code}). ${errors}`)));
    server.stdout.setEncoding('utf8').on('data', chunk => {
      pending += chunk;
      const lines = pending.split(/\r?\n/);
      pending = lines.pop();
      const address = lines.find(line => /^http:\/\/127\.0\.0\.1:\d+\/[^/]+\/$/.test(line.trim()));
      if (address) settle(resolve, address.trim());
    });
  });
}

async function waitForText(page, selector, text) {
  try {
    await page.waitForFunction(([css, value]) => document.querySelector(css)?.textContent.includes(value),
      [selector, text]);
  } catch (error) {
    const actual = await page.locator(selector).textContent({timeout:1000}).catch(() => null);
    throw new Error(`Expected ${JSON.stringify(text)} in ${selector}. Received ${JSON.stringify(actual)}.`, {cause:error});
  }
}

async function noHorizontalOverflow(page) {
  const width = await page.evaluate(() => ({
    actual:document.documentElement.scrollWidth, viewport:document.documentElement.clientWidth,
  }));
  assert.ok(width.actual <= width.viewport, `Horizontal overflow at ${width.viewport}px: ${width.actual}px`);
}

// Check the cascade as well as the source. A valid token can still be overridden
// by a component utility, native padding, or an SVG's intrinsic dimensions.
async function checkSizes(scope) {
  const violations = await scope.locator('body').evaluate(async body => {
    await document.fonts.ready;
    const errors = [];
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
    const matches = (px, steps) => steps.some(n => Math.abs(px - n * rem / 16) < 0.6);
    for (const node of body.querySelectorAll('button, svg, input[type=submit], .release-actions summary')) {
      const {width, height} = node.getBoundingClientRect();
      if (node.closest('details:not([open]) > :not(summary)')) continue;
      if (!node.getClientRects().length || getComputedStyle(node).visibility === 'hidden') continue;
      const name = node.id || node.outerHTML.slice(0,90);
      if (node.matches('svg')) {
        if (!matches(width,[16,20,24]) || Math.abs(width-height) > 0.5)
          errors.push([name, width, height]);
        continue;
      }
      const style = getComputedStyle(node);
      const min = parseFloat(style.minHeight);
      const sizes = node.matches('.primary, #section-toggle') ? [44] :
        node.matches('#overview-coverage button, .bar nav button') ? [32] :
        node.matches('#section-options button') ? [36] : [32,36,44];
      const range = document.createRange();
      range.selectNodeContents(node);
      const lines = Array.from(range.getClientRects()).filter(r => r.width && r.height);
      const growing = lines.some(r => lines.some(other => r.top >= other.bottom));
      if (!matches(min,sizes) || height + 0.5 < min ||
          (!growing && Math.abs(height-min) > 0.6) || node.scrollHeight > node.clientHeight + 1)
        errors.push([name, 'minimum', min, 'rendered', height, 'content', node.scrollHeight]);
    }
    return errors;
  });
  assert.deepEqual(violations, [], 'Nonstandard or clipped controls and icons');
}

async function downloadedText(page, selector, filename) {
  const [download] = await Promise.all([page.waitForEvent('download'), page.locator(selector).click()]);
  assert.equal(download.suggestedFilename(), filename);
  return fs.readFile(await download.path(),'utf8');
}

async function captureFixture(state) {
  const key = path.join(state, 'fixture.key');
  const cert = path.join(state, 'fixture.pem');
  await run('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
    '-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
    '-addext','basicConstraints=critical,CA:FALSE'], {timeout,windowsHide:true});
  let requests = 0;
  const server = https.createServer({key:await fs.readFile(key),cert:await fs.readFile(cert)}, (_, response) => {
    requests++;
    response.writeHead(200, {'Content-Type':'text/html', 'Set-Cookie':requests === 1 ? 'test=redacted; Secure' : 'test=redacted; HttpOnly',
      'Strict-Transport-Security':`max-age=${requests === 1 ? 60 : 31536000}`});
    response.end('<title>Loopback fixture</title>');
  });
  await new Promise((resolve, reject) => server.once('error',reject).listen(0,'127.0.0.1',resolve));
  return {server,cert,url:`https://127.0.0.1:${server.address().port}/`,requests:() => requests};
}

async function checkDetailVariants(page) {
  // Exercise saved records that the current example pair does not produce.
  const views = await page.evaluate(() => {
    const render = item => {
      detail(item);
      return document.querySelector('#detail').innerText;
    };
    const audit = ui.items.find(item => item.check.rule_id === 'A09-01');
    const stale = render({...audit, change:{status:'not_comparable', reason:'candidate_insufficient_evidence'},
      check:{...audit.check, verdict:'insufficient_evidence', reason:'stale_capture', expected:{policy:'audit required'}, observed:null}});
    const missing = render({...audit, missing:true, change:{status:'not_comparable', reason:'candidate_control_missing'}});
    const account = ui.items.find(item => item.id === 'A02-02/accounts-https');
    const legacy = render({...account, change:{status:'new', reason:'no_baseline_failure'},
      check:{...account.check, fix:null, verify:null, location:null, evidence_refs:null}});
    const passed = render(ui.items.find(item => item.id === 'A01-01/orders-viewer'));
    detail(ui.items.find(item => item.id === ui.selected));
    return {stale, missing, legacy, passed};
  });
  assert.match(views.stale, /Expected[\s\S]*Observed[\s\S]*audit required[\s\S]*Not recorded in this report/);
  assert.match(views.stale, /The audit evidence belongs to another build or revision\. Collect a fresh sign-in audit for build 42\./);
  assert.match(views.missing, /No record in the candidate build/);
  assert.doesNotMatch(views.missing, /How to fix|Verified fixed/);
  assert.match(views.legacy, /New failure/);
  assert.match(views.legacy, /How to fix\s+Not recorded in this report\./);
  assert.match(views.passed, /Passed . Route authorization[\s\S]*Unchanged[\s\S]*Build 41[\s\S]*Build 42/);
}

async function checkCapturedViews(page, cli, visit, fixtureServer) {
  const capture = () => cli('check', fixtureServer.url);
  await capture();
  const urlReport = await capture();
  const urlRun = (await cli('history')).history[0].id;
  const urlCoverage = (await cli('coverage', urlRun)).rows;
  assert.equal(urlCoverage.length, 6);
  assert.equal(urlCoverage.filter(row => row.source === 'url').length, 3);
  assert.equal(urlCoverage.filter(row => row.verdict === 'insufficient_evidence').length, 3);
  const checkIds = urlCoverage.flatMap(row => row.check_ids);
  assert.equal(checkIds.length, new Set(checkIds).size);
  assert.deepEqual(checkIds.sort(), urlReport.checks.map(check => check.id).sort());

  const combined = await cli('check', fixtureServer.url, '--bundle', fixture(42));
  const combinedRun = (await cli('history')).history[0].id;
  assert.equal(fixtureServer.requests(), 3);

  const open = async (id, build) => {
    await page.locator('#report-history').selectOption(`run:${id}`);
    await page.waitForFunction(expected => window.currentAssessment()?.build_id === expected, build);
  };
  await visit('overview');
  await open(urlRun, urlReport.build_id);
  await waitForText(page, '#release', 'HTTPS assessment');
  assert.doesNotMatch(await page.locator('#release').innerText(), /Application evidence/i);
  assert.ok(urlCoverage.some(row => row.category === 'A01:2025' && row.verdict === 'insufficient_evidence'));
  assert.equal(await page.locator('#overview-coverage td').getByText('HTTPS capture', {exact:true}).count(), 3);
  await waitForText(page,'#overview-coverage','Application evidence required');
  await waitForText(page,'#overview-coverage','HTTPS headers (HSTS)');
  await waitForText(page,'#overview-coverage','Cookie Secure flag');
  await waitForText(page,'#change-list','0 cookies with Secure');
  await visit('coverage');
  const scope = page.locator('#coverage tbody tr');
  const captureRow = scope.filter({hasText:'HTTPS capture'});
  const counts = (await captureRow.locator('td').allTextContents()).slice(1).map(Number);
  assert.equal(counts.reduce((sum, count) => sum + count, 0), 3);
  await waitForText(page,'#coverage','Application evidence required');
  await visit('site');
  await waitForText(page,'#policy-results','HSTS');
  await visit('compare');
  await waitForText(page,'#deltas','1 cookie with Secure');
  await waitForText(page,'#deltas','0 cookies with Secure');
  await page.waitForFunction(() =>
    document.querySelector('#deltas')?.textContent.replace(/[^0-9]/g, '').includes('31536000'));
  await visit('coverage');
  await waitForText(page,'#scope-rows','Not assessed');
  await visit('findings');
  for (const [rule, phrase] of [
    ['A07-URL', 'At least one cookie in this response lacked Secure.'],
    ['A01-01', 'Export the route and role policy'],
  ]) {
    await page.locator('#search').fill(rule);
    await page.locator('#checks button').first().click();
    const detail = await page.locator('#detail').innerText();
    assert.ok(detail.includes(phrase), detail);
    if (rule === 'A07-URL') {
      assert.match(detail, /What happened[\s\S]*Why it matters[\s\S]*Expected[\s\S]*Observed[\s\S]*How to fix[\s\S]*How to verify/);
      await page.locator('#detail summary').filter({hasText:'Technical evidence'}).click();
      assert.match(await page.locator('#detail').innerText(), /visible_cookie_missing_secure/);
    } else {
      assert.doesNotMatch(detail, /Why it matters|How to fix/);
    }
    assert.doesNotMatch(await page.locator('#detail').innerText(), /test=redacted/);
  }
  await page.locator('#search').fill('');
  await open(combinedRun, combined.build_id);
  await waitForText(page, '#release', 'HTTPS assessment  /  Application evidence');
  await visit('coverage');
  await waitForText(page,'#scope-rows','Application evidence');
  const combinedRows = (await cli('coverage', combinedRun)).rows;
  assert.ok(combinedRows.some(row => row.category === 'A02:2025' && row.source === 'url'));
  for (const [source, label] of [['url','HTTPS capture'], ['application','Application evidence']]) {
    const expected = combinedRows.filter(row => row.source === source).length;
    assert.ok(expected > 0);
    assert.equal(await page.locator('#scope-rows td').getByText(label,{exact:true}).count(), expected);
  }
  await open(urlRun, urlReport.build_id);
  await visit('timeline');
  await waitForText(page,'#timeline-list','Verified fixed');
  assert.equal(fixtureServer.requests(), 3);
}

async function checkOverviewLayout(page) {
  for (const width of [320, 375, 390, 768, 1380]) {
    await page.setViewportSize({width, height:900});
    await noHorizontalOverflow(page);
    const issues = await page.locator('#overview-coverage').evaluate(async table => {
      await document.fonts.ready;
      const errors = [];
      const badges = table.querySelectorAll('td .chip');
      const rows = table.querySelectorAll('tbody tr');
      if (!rows.length || badges.length !== rows.length) errors.push(['Expected one verdict per row', badges.length]);
      const audit = [...table.querySelectorAll('td')].find(cell => cell.textContent.startsWith('A09'));
      if (!audit || audit.scrollWidth > audit.clientWidth || audit.getBoundingClientRect().right > innerWidth + 1)
        errors.push('A09 category missing or clipped');
      for (const badge of badges) {
        const range = document.createRange();
        range.selectNodeContents(badge);
        const lines = range.getClientRects();
        const cell = badge.closest('td').getBoundingClientRect();
        const bounds = range.getBoundingClientRect();
        if (lines.length !== 1 || bounds.left < Math.max(0, cell.left) - 0.5 ||
            bounds.right > Math.min(innerWidth, cell.right) + 0.5 ||
            bounds.top < cell.top - 0.5 || bounds.bottom > cell.bottom + 0.5)
          errors.push([badge.textContent, lines.length, bounds.toJSON()]);
      }
      return errors;
    });
    assert.deepEqual(issues, [], 'Verdict bounds at ' + width);
    await page.locator('#overview-coverage button').first().focus();
    await page.keyboard.press('Tab');
    assert.ok(await page.locator('#overview-coverage button').nth(1).evaluate(node =>
      node.matches(':focus-visible') && getComputedStyle(node).outlineStyle !== 'none'));
  }
}

async function checkOverview(page, result, visit) {
  await page.evaluate(report => window.openAssessment(report), result);
  await page.locator('#overview-coverage button').first().waitFor();
  assert.equal(await page.locator('#changes').isVisible(), false);
  for (const resource of ['accounts-https', 'api-https']) {
    const link = page.locator('#overview-coverage button').filter({hasText:resource});
    await link.focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('#checks [aria-pressed=true]').getAttribute('data-check'), 'A02-02/' + resource);
    await visit('overview');
  }
  const current = result.checks.filter(check => check.verdict === 'pass').slice(0, 4);
  current.push(result.checks.find(check => check.verdict === 'fail'),
    {...result.checks.find(check => check.category.startsWith('A09')),
      verdict:'insufficient_evidence', reason:'stale_capture'});
  const mixed = {...result, checks:current};
  await page.evaluate(report => window.openAssessment(report), mixed);
  await waitForText(page,'#outcomes','4 passed');
  await waitForText(page,'#overview-coverage','Security logging and alerting failures');
  assert.deepEqual(await page.locator('#outcomes button').allTextContents(), ['1 failed','4 passed','1 not assessed']);
  assert.deepEqual(await page.locator('#highlights .chip').allTextContents(), ['Failed','Not assessed']);
  await checkOverviewLayout(page);
  for (const checks of [current.slice(0,4), []]) {
    await page.evaluate(report => window.openAssessment(report), {...result, checks});
    assert.ok(await page.locator('#attention').isHidden());
    await page.waitForFunction(count => document.querySelectorAll('#overview-coverage tbody tr').length === count, checks.length);
    if (checks.length) {
      await waitForText(page,'#outside-report','Security logging and alerting failures');
      assert.doesNotMatch(await page.locator('#overview-coverage').innerText(), /A09/);
      await page.locator('#outside-report button').click();
      assert.ok(await page.locator('#scope-rows').isVisible());
      await visit('overview');
    }
    if (!checks.length) assert.match(await page.locator('#overview').innerText(), /No checks were evaluated/);
  }
}


async function checkAdviceSelection(page, visit, candidate, baseline) {
  await visit('compare');
  await page.locator('#saved-baseline').selectOption(baseline);
  await page.waitForFunction(id => ui.baselineId === id, baseline);
  await visit('hardcore');
  await page.locator('#advice-picker summary').click();
  await page.fill('#advice-model','fixture-model');

  let onAdvice;
  async function requestAdvice() {
    const pending = new Promise(resolve => { onAdvice = resolve; });
    await page.click('#advice-form button');
    return pending;
  }
  const message = page.locator('#message');
  await page.route('**/action', async route => {
    const request = route.request().postDataJSON();
    if (request.action !== 'advise') return route.continue();
    const held = new Promise(release => onAdvice({request,release}));
    if (await held) return route.fulfill({status:500,json:{error:'Fixture failure'}});
    const response = await route.fetch({data:{...request,action:'view'}});
    await route.fulfill({response});
  });
  const success = await requestAdvice();
  assert.equal(success.request.id, candidate);
  assert.equal(success.request.baseline_id, baseline);
  await visit('compare');
  await page.locator('#saved-baseline').selectOption('');
  await page.waitForFunction(() => !ui.baselineId);
  success.release(false);
  await page.waitForFunction(() => !ui.busy);
  assert.equal(await message.textContent(), '');
  await visit('hardcore');
  const failure = await requestAdvice();
  failure.release(true);
  await page.waitForFunction(() => !ui.busy);
  assert.equal(await message.textContent(), 'Fixture failure');
  const stale = await requestAdvice();
  await page.locator('#report-history').selectOption('run:' + baseline);
  await page.waitForFunction(id => ui.data.id === id, baseline);
  await page.evaluate(() => notify('New selection'));
  stale.release(true);
  await page.waitForFunction(() => !ui.busy);
  await page.unroute('**/action');
  assert.equal(await message.textContent(), 'New selection');
  assert.equal(await page.evaluate(() => ui.data.id), baseline);
  await page.locator('#report-history').selectOption('run:' + candidate);
  await page.waitForFunction(id => ui.data.id === id && !ui.busy, candidate);
}

// A defaults write advances the ledger version without changing the report.
// Exercise the refresh at a known point instead of racing the five-second timer.
async function checkPreferenceRefresh(page) {
  return page.evaluate(async () => {
    const heading = document.querySelector('#detail h2');
    const settings = await action('policy');
    await action('policy', {settings});
    const {version} = await action('version');
    await pollLatest();
    return {
      menuOpen: byId('section-toggle').getAttribute('aria-expanded') === 'true',
      sameHeading: heading.isConnected,
      refreshed: ui.version === version,
    };
  });
}

async function test() {
  assert.ok(process.env.CHROMIUM_PATH, 'Set CHROMIUM_PATH to the Chromium executable.');
  const state = await fs.mkdtemp(path.join(os.tmpdir(), 'rustscope-workbench-browser-'));
  const env = {...process.env, RUSTSCOPE_STATE:state};
  const cli = async (...args) => {
    const {stdout} = await run(executable, [...args,'--format','json'], {
      cwd:root, env, timeout, encoding:'utf8', windowsHide:true,
    });
    return JSON.parse(stdout);
  };
  const pageErrors = [];
  let server, serverClosed, browser, fixtureServer;
  try {
    fixtureServer = await captureFixture(state);
    env.RUSTSCOPE_TEST_CA_PEM = fixtureServer.cert;
    server = spawn(executable, ['viz','--port','0','--no-open'], {cwd:root, env, windowsHide:true});
    serverClosed = new Promise(resolve => server.once('close',resolve));
    const url = await serverUrl(server);
    browser = await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_PATH, timeout});
    const page = await browser.newPage({viewport:{width:1360,height:900}});
    page.setDefaultTimeout(timeout);
    page.on('pageerror', error => pageErrors.push(error));
    for (const [asset, mime] of [['workbench.js','text/javascript'],['workbench.css','text/css']]) {
      const response = await page.request.get(url + asset);
      assert.equal(response.status(), 200);
      assert.match(response.headers()['content-type'], new RegExp(`^${mime}`));
      assert.equal(response.headers()['x-content-type-options'], 'nosniff');
    }
    await page.goto(url);
    await waitForText(page,'#release','Run a check');
    assert.ok(await page.locator('#workbench').isHidden());
    const checkScope = async () => {
      await waitForText(page, '#check-heading', 'HTTPS assessment');
      const scope = await page.locator('#request-scope').innerText();
      for (const phrase of ['authorized', 'One HTTPS request', 'certificate validation', 'HSTS',
        'Secure flag', 'Redirects are not followed', 'Access control', 'SQL binding', 'audit logs',
        'application evidence']) assert.ok(scope.includes(phrase), phrase);
    };
    await checkScope();
    await checkSizes(page);

    const before = await cli('check','--bundle',fixture(41),'--save');
    const savedBefore = (await cli('history')).history[0].id;
    await waitForText(page,'#release','Build 41');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), before);

    await page.locator('#new-check').click();
    await checkScope();
    const bundlePicker = page.locator('#bundle-picker > summary');
    if (await bundlePicker.count()) await bundlePicker.click();
    await page.locator('#check-bundle').setInputFiles(fixture(42));
    await page.locator('#check-form button.primary').click();
    await waitForText(page,'#release','Build 42');
    await waitForText(page, '#release', 'Application evidence');
    assert.doesNotMatch(await page.locator('#release').innerText(), /HTTPS|request/i);
    assert.equal(await page.locator('#check-bundle').inputValue(), '');
    const after = await cli('report','latest');
    assert.equal(String(after.build_id),'42');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);
    await noHorizontalOverflow(page);

    assert.ok(await page.locator('#section-toggle').isHidden());
    const more = page.getByRole('button',{name:'More',exact:true});
    const secondary = ['site','coverage','timeline','reports'];
    await more.waitFor();
    assert.equal(await more.getAttribute('aria-expanded'),'false');
    assert.deepEqual(await page.locator('#more-sections [data-page]').evaluateAll(
      nodes => nodes.map(node => node.dataset.page)), secondary);
    await page.locator('#sections [data-page=overview]').focus();
    for (const route of ['findings','fixes','compare','more-toggle',...secondary,'hardcore']) {
      await page.keyboard.press('Tab');
      assert.equal(await page.evaluate(() => document.activeElement.dataset.page || document.activeElement.id), route);
      if (route === 'more-toggle') await page.keyboard.press('Enter');
    }
    await more.click();
    const visit = async name => {
      const tab = page.locator('#sections [data-page="' + name + '"]');
      const toggle = page.locator('#section-toggle');
      if (await toggle.isVisible()) {
        await toggle.focus();
        await page.keyboard.press('Enter');
        assert.equal(await toggle.getAttribute('aria-expanded'),'true');
        await checkSizes(page);
      }
      if (secondary.includes(name) && await tab.isHidden()) {
        await more.focus();
        await page.keyboard.press('Space');
        assert.equal(await more.getAttribute('aria-expanded'),'true');
        await page.keyboard.press('Tab');
        assert.equal(await page.evaluate(() => document.activeElement.dataset.page),'site');
      }
      assert.ok(await tab.isVisible());
      await tab.focus();
      await page.keyboard.press('Enter');
      assert.equal(await tab.getAttribute('aria-pressed'), 'true');
      if (await toggle.isVisible()) assert.equal(await toggle.getAttribute('aria-expanded'),'false');
    };
    assert.ok(await page.locator('#overview').isVisible());
    assert.ok(await page.locator('#check-form').isHidden());
    const coverageTable = page.locator('#overview-coverage [data-slot=table]');
    await coverageTable.waitFor();
    assert.equal(await page.locator('#overview-coverage tbody tr').count(), after.checks.length);
    await checkOverviewLayout(page);
    assert.deepEqual(await page.locator('#overview h2:visible').allTextContents(),
      ['Needs attention', 'Assessment', 'Changes since build 41']);
    assert.deepEqual(await coverageTable.locator('th').allTextContents(),
      ['OWASP category', 'Check', 'Source', 'Verdict']);
    await page.setViewportSize({width:1360,height:900});
    await page.locator('#highlights [data-slot=button]').first().waitFor();
    await checkSizes(page);
    const coverageButton = coverageTable.locator('[data-slot=button]').first();
    await coverageButton.focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('#sections [data-page=findings]').getAttribute('aria-pressed'), 'true');
    await visit('coverage');
    await waitForText(page,'#scope-rows','A01');
    await more.click();
    assert.ok(await page.locator('[data-page=coverage]').isHidden());
    await page.locator('#new-check').click();
    await page.locator('#new-check').click();
    assert.ok(await page.locator('#overview').isVisible());
    await visit('timeline');
    await waitForText(page,'#timeline-list','41');
    const savedAfter = (await cli('history')).history[0].id;
    await page.locator('#report-history').selectOption(`run:${savedAfter}`);
    await cli('check','--bundle',fixture(41),'--save');
    const newer = (await cli('history')).history[0].id;
    assert.notEqual(newer, savedAfter);
    await page.waitForFunction(() => !ui.busy);
    await checkAdviceSelection(page, visit, savedAfter, savedBefore);
    await visit('hardcore');
    await page.click('#start-hardcore');
    const model = page.locator('#check-model');
    assert.ok(await model.isEnabled());
    await model.fill('fixture-model');
    await page.selectOption('#check-mode','standard');
    assert.ok(await model.isDisabled());
    await page.click('#save-defaults');
    await waitForText(page,'#policy-status','Defaults saved');
    await page.selectOption('#check-mode','hardcore');
    await page.click('#load-defaults');
    await waitForText(page,'#policy-status','Saved defaults loaded');
    assert.ok(await model.isDisabled());
    await page.click('#new-check');
    await visit('fixes');
    const fix = page.locator('#queue > details').first();
    await fix.locator('summary').first().click();
    assert.match(await fix.innerText(), /How to verify · Capture fresh HTTPS headers/);
    assert.doesNotMatch(await fix.innerText(), /"jobs"|"resources"/);
    await fix.locator('details summary').click();
    assert.match(await fix.innerText(), /"jobs"/);
    await page.setViewportSize({width:1280,height:720});
    await visit('findings');
    const audit = page.locator('#checks [data-check^=A09]');
    await audit.click();
    const heading = await page.locator('#detail h2').boundingBox();
    assert.ok(heading.y >= 0 && heading.y + heading.height <= 720, JSON.stringify(heading));
    assert.ok(await audit.evaluate(node => document.activeElement === node));
    await visit('overview');
    for (const width of [390, 1360]) {
      await page.setViewportSize({width, height:660});
      if (width === 390) {
        await page.locator('#section-toggle').click();
        const {menuOpen} = await checkPreferenceRefresh(page);
        assert.ok(menuOpen, 'A preference refresh closed the section menu');
        await page.keyboard.press('Escape');
      }
      for (const keyboard of [true, false]) {
        await visit('overview');
        const failed = page.locator('#highlights button').filter({hasText:'Failed'}).first();
        if (keyboard) await failed.press('Enter');
        else await failed.click();
        assert.ok(await page.locator('#detail').evaluate(node => node === document.activeElement));
        if (width === 1360 && keyboard) {
          const {sameHeading, refreshed} = await checkPreferenceRefresh(page);
          assert.ok(refreshed, 'The new ledger version was not consumed');
          assert.ok(sameHeading, 'A preference refresh replaced the active finding');
        }
        for (const selector of ['#detail h2', '#detail .slate p']) {
          const bounds = await page.locator(selector).first().boundingBox();
          assert.ok(bounds && bounds.y >= 0 && bounds.y + bounds.height <= 660,
            selector + ' outside viewport at ' + width);
        }
        await page.getByRole('button',{name:'Open record comparison'}).click();
        await noHorizontalOverflow(page);
        for (const label of ['Difference', 'Changed']) {
          const lines = await page.locator('#comparison').getByText(label,{exact:true}).first().evaluate(node => {
            const range = document.createRange();
            range.selectNodeContents(node);
            return range.getClientRects().length;
          });
          assert.equal(lines, 1, label + ' at ' + width);
        }
      }
    }
    await page.setViewportSize({width:1360,height:900});
    await visit('findings');
    await cli('review',checkId,'--run',savedAfter,'--decision','awaiting_verification',
      '--author','CLI reviewer','--rationale','Check the updated headers');
    await page.evaluate(() => pollLatest());
    await waitForText(page,'#detail','Awaiting verification');
    await checkDetailVariants(page);
    await page.locator('#search').fill('A02-02/accounts-https');
    await page.locator('#checks button').first().click();
    await page.getByRole('button',{name:'Open record comparison'}).click();
    assert.ok(await page.locator('#left-record').isVisible());
    assert.equal(await page.evaluate(() => document.activeElement.id), 'left-record');
    assert.deepEqual(await page.evaluate(() => ['left-record','right-record'].map(field => {
      const record = ui.records[byId(field).value];
      return [record.kind, record.check.id];
    })), [['Baseline','A02-02/accounts-https'],['Candidate','A02-02/accounts-https']]);
    await visit('findings');
    await page.locator('#search').fill(checkId);
    await page.locator('#checks button').first().click();
    await page.getByText('Record a decision',{exact:true}).click();
    await checkSizes(page);
    await page.locator('#detail [name=decision]').selectOption('confirmed');
    await page.locator('#detail [name=author]').fill('Browser reviewer');
    await page.locator('#detail [name=rationale]').fill('Confirmed from the saved capture.');
    await page.getByRole('button',{name:'Save decision',exact:true}).click();
    await waitForText(page,'#message','Decision saved');
    const reviewed = await cli('findings',savedAfter,'--decision','confirmed');
    assert.deepEqual(reviewed.map(row => row.id), [checkId]);
    assert.deepEqual(await cli('findings',newer,'--decision','confirmed'), []);
    assert.equal(await page.locator('#report-history').inputValue(), `run:${savedAfter}`);

    await visit('reports');
    await page.locator('#export-format').selectOption('json');
    const exported = JSON.parse(await downloadedText(page,'#export','rustscope-evidence.json'));
    assert.deepEqual(exported.selected_checks.map(row => row.id), [checkId]);
    assert.equal(exported.selected_checks[0].decision,'confirmed');
    const full = JSON.parse(await downloadedText(page,'#download-run','rustscope-run.json'));
    assert.deepEqual(full, after);

    await page.setViewportSize({width:390,height:800});
    await page.locator('#section-toggle').click();
    await more.click();
    assert.equal(await more.getAttribute('aria-expanded'),'false');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Enter');
    assert.equal(await more.getAttribute('aria-expanded'),'true');
    assert.ok(await page.locator('[data-page=reports][aria-pressed=true]').isVisible());
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#section-toggle').getAttribute('aria-expanded'),'false');
    assert.equal(await page.evaluate(() => document.activeElement.id),'section-toggle');
    for (const route of ['overview','site','coverage','timeline','reports','compare','fixes','findings','hardcore']) {
      await visit(route);
      await noHorizontalOverflow(page);
      await checkSizes(page);
    }
    await page.setViewportSize({width:375,height:800});
    await noHorizontalOverflow(page);
    await page.locator('#projects-tab').click();
    const projects = page.frameLocator('#projects');
    await projects.locator('input[name=user]').waitFor();
    await checkSizes(projects);
    await page.getByText('Create a local account',{exact:true}).click();
    const username = 'browserowner';
    const password = 'fixture-only-password-123';
    await page.locator('#account-user').fill(username);
    await page.locator('#account-password').fill(password);
    await page.locator('#account-form button').click();
    await waitForText(page,'#account-status','Account created');
    assert.equal(await page.locator('#projects').getAttribute('inert'), null);
    await noHorizontalOverflow(page);
    await projects.locator('input[name=user]').fill(username);
    await projects.locator('input[name=password]').fill(password);
    await projects.getByRole('button',{name:'Sign in',exact:true}).click();
    await projects.locator('#sidebar').waitFor();

    await page.setViewportSize({width:1360,height:900});
    await projects.locator('a[href="#projects"]').click();
    await projects.getByLabel('Project ID').fill('shared-checks');
    await checkSizes(projects);
    await projects.getByRole('button',{name:'Create project',exact:true}).click();
    await Promise.all([
      page.waitForEvent('dialog').then(dialog => dialog.accept()),
      projects.getByRole('button',{name:'Share current workbench run',exact:true}).click(),
    ]);
    await projects.getByRole('button',{name:'Open in workbench',exact:true}).click();
    await page.locator('#save-report').waitFor();
    assert.equal(await page.locator('#report-history').inputValue(),'files');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);

    await page.locator('#report-history').selectOption(`run:${savedAfter}`);
    await page.locator('#save-report').waitFor({state:'hidden'});
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);
    await checkOverview(page, after, visit);
    const incomplete = JSON.parse(await fs.readFile(fixture(42),'utf8'));
    const query = incomplete.observations.find(row => row.rule_id === 'A05-01');
    delete query.data.ci_assertion_passed;
    const bundle = path.join(state,'missing-assertion.json');
    await fs.writeFile(bundle, JSON.stringify(incomplete));
    const report = await cli('check','--bundle',bundle);
    await page.evaluate(result => window.openAssessment(result), report);
    await page.locator('#overview-coverage button').filter({hasText:'order-lookup'}).click();
    const explanation = await page.locator('#detail .slate').first().innerText();
    assert.match(explanation, /Provide ci_assertion_passed as a boolean/);
    assert.doesNotMatch(explanation, /does not identify/);
    await checkCapturedViews(page, cli, visit, fixtureServer);
    assert.deepEqual(pageErrors, []);
    console.log('Workbench browser regression passed.');
  } catch (error) {
    if (pageErrors.length) console.error('Uncaught browser errors', pageErrors);
    throw error;
  } finally {
    try {
      await browser?.close();
    } finally {
      server?.kill();
      await serverClosed;
      if (fixtureServer) await new Promise(resolve => fixtureServer.server.close(resolve));
      await fs.rm(state, {recursive:true, force:true, maxRetries:5, retryDelay:100});
    }
  }
}

test().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
