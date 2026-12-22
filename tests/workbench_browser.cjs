// Run from a checkout after `cargo build --locked`:
//   node tests/workbench_browser.cjs
// Install playwright-core and set CHROMIUM_PATH to a Chromium executable.
// PLAYWRIGHT_PATH can point to an absolute path to the playwright-core module.
// RUSTSCOPE_BIN can override the default target/debug executable.
const assert = require('node:assert/strict');
const {execFile, spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {promisify} = require('node:util');
const {chromium} = require(process.env.PLAYWRIGHT_PATH || 'playwright-core');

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
  await page.waitForFunction(([css, value]) => document.querySelector(css)?.textContent.includes(value),
    [selector, text]);
}

async function noHorizontalOverflow(page) {
  const width = await page.evaluate(() => ({
    actual:document.documentElement.scrollWidth, viewport:document.documentElement.clientWidth,
  }));
  assert.ok(width.actual <= width.viewport, `Horizontal overflow at ${width.viewport}px: ${width.actual}px`);
}

async function downloadedText(page, selector, filename) {
  const [download] = await Promise.all([page.waitForEvent('download'), page.locator(selector).click()]);
  assert.equal(download.suggestedFilename(), filename);
  return fs.readFile(await download.path(),'utf8');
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
  let server, serverClosed, browser;
  try {
    server = spawn(executable, ['viz','--port','0','--no-open'], {cwd:root, env, windowsHide:true});
    serverClosed = new Promise(resolve => server.once('close',resolve));
    const url = await serverUrl(server);
    browser = await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_PATH, timeout});
    const page = await browser.newPage({viewport:{width:1360,height:900}});
    page.setDefaultTimeout(timeout);
    page.on('pageerror', error => pageErrors.push(error));
    await page.goto(url);
    await waitForText(page,'#release','Run a check');
    assert.ok(await page.locator('#workbench').isHidden());

    const before = await cli('check','--bundle',fixture(41),'--save');
    await waitForText(page,'#release','Build 41');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), before);

    await page.locator('#check-bundle').setInputFiles(fixture(42));
    await page.locator('#check-form button.primary').click();
    await waitForText(page,'#release','Build 42');
    assert.equal(await page.locator('#check-bundle').inputValue(), '');
    const after = await cli('report','latest');
    assert.equal(String(after.build_id),'42');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);
    await noHorizontalOverflow(page);

    await page.locator('#search').fill(checkId);
    await page.locator('#checks button').first().click();
    await page.getByText('Record a decision',{exact:true}).click();
    await page.locator('#detail [name=decision]').selectOption('confirmed');
    await page.locator('#detail [name=author]').fill('Browser reviewer');
    await page.locator('#detail [name=rationale]').fill('Confirmed from the saved capture.');
    await page.getByRole('button',{name:'Save decision',exact:true}).click();
    await waitForText(page,'#message','Decision saved');
    const reviewed = await cli('findings','--decision','confirmed');
    assert.deepEqual(reviewed.map(row => row.id), [checkId]);

    await page.getByText('Export filtered checks',{exact:true}).click();
    await page.locator('#export-format').selectOption('json');
    const exported = JSON.parse(await downloadedText(page,'#export','rustscope-evidence.json'));
    assert.deepEqual(exported.selected_checks.map(row => row.id), [checkId]);
    assert.equal(exported.selected_checks[0].decision,'confirmed');
    const full = JSON.parse(await downloadedText(page,'#download-run','rustscope-run.json'));
    assert.deepEqual(full, after);

    await page.setViewportSize({width:375,height:800});
    await noHorizontalOverflow(page);
    await page.locator('#projects-tab').click();
    const projects = page.frameLocator('#projects');
    await projects.locator('input[name=user]').waitFor();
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
    await projects.getByRole('button',{name:'Create project',exact:true}).click();
    await Promise.all([
      page.waitForEvent('dialog').then(dialog => dialog.accept()),
      projects.getByRole('button',{name:'Share current workbench run',exact:true}).click(),
    ]);
    await projects.getByRole('button',{name:'Open in workbench',exact:true}).click();
    await page.locator('#save-report').waitFor();
    assert.equal(await page.locator('#report-history').inputValue(),'files');
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);

    await page.locator('#report-history').selectOption('');
    await page.locator('#save-report').waitFor({state:'hidden'});
    assert.deepEqual(await page.evaluate(() => window.currentAssessment()), after);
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
      await fs.rm(state, {recursive:true, force:true, maxRetries:5, retryDelay:100});
    }
  }
}

test().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
