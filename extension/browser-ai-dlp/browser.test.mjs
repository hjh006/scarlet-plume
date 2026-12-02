import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtemp, rm} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {managedChatFixture} from './fixture/server.mjs';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const packageScript = fileURLToPath(new URL('pack.py', import.meta.url));
const ready = 'form[data-scarlet-ai-dlp-ready]';
const status = '[data-scarlet-ai-dlp-status]';

async function start(t, mode) {
  const root = await mkdtemp(join(tmpdir(), 'scarlet-browser-dlp-'));
  const fixture = managedChatFixture();
  let browser;
  t.after(async () => {
    if (browser) await browser.close();
    if (fixture.server.listening) await new Promise(resolve => fixture.server.close(resolve));
    await rm(root, {recursive: true, force: true});
  });
  await new Promise((resolve, reject) => fixture.server.listen(0, '127.0.0.1', resolve).once('error', reject));
  const origin = `http://127.0.0.1:${fixture.server.address().port}`;
  const archive = join(root, 'extension.zip');
  const extension = join(root, 'extension');
  execFileSync('python3', [packageScript, '--origin', origin, '--page', '/managed-chat', '--mode', mode,
    '--version', 'isolated-test', '--category', 'email', '--category', 'phone', '--output', archive]);
  execFileSync('python3', ['-m', 'zipfile', '-e', archive, extension]);
  const executablePath = process.env.SCARLET_DLP_CHROME_EXECUTABLE;
  browser = await chromium.launchPersistentContext(join(root, 'profile'), executablePath ? {
    executablePath,
    args: ['--enable-unsafe-extension-debugging'],
    ignoreDefaultArgs: ['--disable-extensions']
  } : {
    channel: 'chromium',
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`]
  });
  if (executablePath) {
    const browserSession = browser.browser();
    const session = browserSession ? await browserSession.newBrowserCDPSession() : await browser.newCDPSession(browser.pages()[0]);
    const loaded = await session.send('Extensions.loadUnpacked', {path: extension});
    assert.ok(loaded.id, 'temporary profile did not load the packaged extension');
  }
  const page = await browser.newPage();
  const open = async () => {
    await page.goto(`${origin}/managed-chat`);
    await page.locator(`${ready}[data-scarlet-ai-dlp-ready="${mode}"]`).waitFor({timeout: 5000});
  };
  await open();
  return {origin, open, page, submissions: fixture.submissions};
}

async function paste(page, text) {
  return page.locator('textarea').evaluate((input, value) => {
    const data = new DataTransfer();
    data.setData('text/plain', value);
    const event = new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true});
    return input.dispatchEvent(event);
  }, text);
}

test('MV3 block pilot inspects the DOM and controls real form delivery', async t => {
  const {page, open, origin, submissions} = await start(t, 'block');
  const prompt = page.locator('textarea');
  const attach = page.locator('input[type=file]');
  const submit = page.getByRole('button', {name: '提交示例'});
  const posts = [];
  page.on('request', request => { if (request.method() === 'POST') posts.push(new URL(request.url()).pathname); });

  await prompt.fill('fixture@');
  await prompt.evaluate(node => node.setSelectionRange(node.value.length, node.value.length));
  assert.equal(await paste(page, 'example.test'), false);
  assert.match(await page.locator(status).textContent(), /电子邮箱/);
  assert.doesNotMatch(await page.locator(status).textContent(), /fixture@|example\.test/);
  assert.equal(await paste(page, 'sample'), true);

  await prompt.fill('direct typed contact fixture@example.test');
  await submit.click();
  await page.locator(`${status}[data-channel="submit"][data-outcome="matched"]`).waitFor();
  assert.equal(submissions(), 0);

  await prompt.fill('approved sample');
  await attach.setInputFiles({name: 'synthetic-private.csv', mimeType: 'text/csv', buffer: Buffer.from('contact\nfixture@example.test\n')});
  await page.locator(`${status}[data-channel="attachment"][data-outcome="matched"]`).waitFor();
  await submit.click();
  await page.locator(`${status}[data-channel="submit"][data-outcome="matched"]`).waitFor();
  assert.equal(submissions(), 0);
  assert.doesNotMatch(await page.locator(status).textContent(), /synthetic-private/);

  await attach.setInputFiles({name: 'unsupported.pdf', mimeType: 'application/pdf', buffer: Buffer.from('%PDF-1.7')});
  await submit.click();
  await page.locator(`${status}[data-channel="submit"][data-outcome="unsupported"]`).waitFor();
  assert.equal(submissions(), 0);

  await attach.setInputFiles({name: 'clear.txt', mimeType: 'text/plain', buffer: Buffer.from('approved test sample')});
  await submit.click();
  await page.getByText('示例已提交').waitFor();
  assert.equal(submissions(), 1);
  assert.deepEqual(posts, ['/managed-chat']);

  await open();
  await page.locator('form').evaluate(form => form.setAttribute('action', '/different-endpoint'));
  await submit.click();
  await page.locator(`${status}[data-outcome="unsupported"]`).waitFor();
  assert.deepEqual(posts, ['/managed-chat']);

  await page.goto(`${origin}/managed-chat-other`);
  assert.equal(await page.locator(ready).count(), 0);
  assert.equal(await paste(page, 'fixture@example.test'), true);
  assert.equal(await page.locator(status).count(), 0);
});

test('observe mode reports matches and permits the supported form submission', async t => {
  const {page, submissions} = await start(t, 'observe');
  assert.equal(await paste(page, 'fixture@example.test'), true);
  assert.match(await page.locator(status).textContent(), /已观察/);
  await page.locator('textarea').fill('fixture@example.test');
  await page.locator('input[type=file]').setInputFiles({name: 'example.csv', mimeType: 'text/csv', buffer: Buffer.from('phone\n13900000000\n')});
  await page.locator(`${status}[data-channel="attachment"][data-outcome="matched"]`).waitFor();
  await page.getByRole('button', {name: '提交示例'}).click();
  await page.getByText('示例已提交').waitFor();
  assert.equal(submissions(), 1);
});
