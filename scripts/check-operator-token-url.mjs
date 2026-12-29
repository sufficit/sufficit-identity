// This host uses isolated fixtures. Never run it against production.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(process.env.IDENTITY_PLAYWRIGHT_PACKAGE || import.meta.url);
const { chromium } = require('playwright');
const origin = process.argv[2];
assert.equal(new URL(origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 700 } });
  await context.request.get(`${origin}/test-signin/administrator`);
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.setDefaultTimeout(15000);
  await page.goto(`${origin}/management/tokens`);
  await page.waitForLoadState('networkidle');
  const boxes = page.locator('.operator-token-capability input[type="checkbox"]');
  await boxes.first().waitFor();
  assert.ok(await boxes.count() >= 2, 'fixture offers at least two capabilities');
  const capability = index => page.locator('.operator-token-capability').nth(index).locator('code').first().innerText();
  // The styled label covers the native input, so click what a person clicks.
  const toggle = index => page.locator('.operator-token-capability label').nth(index).click();
  const inUrl = () => new URL(page.url()).searchParams.getAll('capability');

  // Anything that rebuilds the page or moves the reader counts as a reload.
  await boxes.nth(1).scrollIntoViewIfNeeded();
  await page.evaluate(() => {
    window.__issuer = document.querySelector('.operator-token-issuer');
    window.__focused = [];
    document.addEventListener('focusin', event => window.__focused.push(event.target.tagName));
  });
  const historyLength = await page.evaluate(() => history.length);

  const [first, second] = [await capability(0), await capability(1)];
  for (const [index, expected] of [[0, [first]], [1, [first, second].sort()]]) {
    await toggle(index);
    await page.waitForFunction(count =>
      new URL(location.href).searchParams.getAll('capability').length === count, expected.length);
    await page.waitForTimeout(400);
    assert.deepEqual(inUrl(), expected);
    assert.ok(await page.evaluate(() => window.__issuer.isConnected), 'the page was rebuilt');
    assert.ok(!(await page.evaluate(() => window.__focused)).includes('H1'), 'focus jumped to the page title');
    assert.ok(await boxes.nth(index).isVisible(), 'the capability list collapsed');
  }
  assert.equal(await page.evaluate(() => history.length), historyLength, 'selecting added browser history');

  // Unchecking leaves the address too, and other parameters survive.
  await toggle(0);
  await page.waitForFunction(() => new URL(location.href).searchParams.getAll('capability').length === 1);
  assert.deepEqual(inUrl(), [second]);

  // The address is still the shareable draft: a real reload restores it.
  await page.reload();
  await page.waitForLoadState('networkidle');
  await page.locator('.operator-token-request').waitFor();
  assert.equal(await page.locator('.operator-token-capability input[type="checkbox"]:checked').count(), 1);
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
