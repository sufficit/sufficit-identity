// This host uses isolated fixtures. Never run it against production.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(process.env.IDENTITY_PLAYWRIGHT_PACKAGE || import.meta.url);
const { chromium } = require('playwright');
const origin = process.argv[2];
assert.equal(new URL(origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.request.get(`${origin}/test-signin/administrator`);
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.setDefaultTimeout(15000);
  await page.goto(`${origin}/management/clients`);
  await page.waitForLoadState('networkidle');
  const ids = () => page.locator('.client-results-table code.client-id').allInnerTexts();
  const waitForFirst = id => page.waitForFunction(expected =>
    document.querySelector('.client-results-table code.client-id')?.textContent === expected, id);
  const waitForParam = (name, value) => page.waitForFunction(([key, expected]) =>
    new URL(location.href).searchParams.get(key) === expected, [name, value]);
  const choose = async (field, index) => {
    await page.locator(`#${field}`).click();
    await page.locator(`[role="listbox"][aria-labelledby]:popover-open [role="option"]`).nth(index).click();
  };
  const search = async value => {
    await page.locator('#client-search').fill(value);
    await page.locator('#client-search').press('Enter');
  };
  await waitForFirst('client-01');

  // Anything that rebuilds the page or moves the reader counts as a reload.
  await page.evaluate(() => {
    window.__note = document.querySelector('#clients-integration-note');
    window.__focused = [];
    document.addEventListener('focusin', event => window.__focused.push(event.target.tagName));
  });
  const historyLength = await page.evaluate(() => history.length);
  const assertSamePage = async step => {
    await page.waitForTimeout(400);
    assert.ok(await page.evaluate(() => window.__note.isConnected), `${step}: the page was rebuilt`);
    assert.ok(!(await page.evaluate(() => window.__focused)).includes('H1'), `${step}: focus jumped to the page title`);
    assert.equal(await page.evaluate(() => history.length), historyLength, `${step}: browser history grew`);
  };

  await page.locator('.clients-pagination button').last().click();
  await waitForFirst('client-26');
  await waitForParam('page', '2');
  await assertSamePage('paging');

  // A filter returns to the first page and queries again.
  await choose('client-type-filter', 1);
  await waitForFirst('client-02');
  await waitForParam('type', 'public');
  await waitForParam('page', null);
  assert.ok((await ids()).every(id => Number(id.slice(-2)) % 2 === 0));
  await assertSamePage('type');

  await search('client-04');
  await waitForFirst('client-04');
  await waitForParam('q', 'client-04');
  assert.deepEqual(await ids(), ['client-04']);
  await assertSamePage('search');

  // The address stays shareable: a real reload restores the filters.
  await page.reload();
  await page.waitForLoadState('networkidle');
  await waitForFirst('client-04');
  assert.equal(await page.locator('#client-search').inputValue(), 'client-04');

  // Leaving and coming back restores them too, and the menu link clears them.
  await page.locator('.client-results-table .client-link').first().click();
  await page.waitForURL(/\/clients\/id-04$/);
  await page.goBack();
  await waitForFirst('client-04');
  assert.equal(new URL(page.url()).searchParams.get('type'), 'public');
  await choose('client-type-filter', 0);
  await waitForParam('type', null);
  await page.locator('nav a[href="clients"], nav a[href$="/management/clients"]').first().click();
  await waitForFirst('client-01');
  await page.waitForLoadState('networkidle');
  assert.equal(await page.locator('#client-search').inputValue(), '');

  // The fixture holds this query until "release" is searched elsewhere; its
  // late answer must not replace the newer one.
  await search('held');
  await waitForParam('q', 'held');
  await search('client-03');
  await waitForFirst('client-03');
  await context.request.get(`${origin}/management/clients?q=release`);
  await page.waitForTimeout(500);
  assert.deepEqual(await ids(), ['client-03'], 'a late answer replaced the current filter');
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
