// The Accounts page: create, rename, change an IAM mode, close and "use this account" for AWS; create and rename for
// Google Cloud and Azure. Names are unique per run, so the specs do not depend on each other.
import { test, expect } from './helpers.mjs';

const run = Date.now().toString(36);
const renamed = (name) => name.replace(/^a-/, 'r-'); // does not contain the old name

async function create(page, cloud, name) {
  await page.goto('/_pogi/accounts');
  await page.getByRole('link', { name: `Create ${cloud === 'aws' ? 'account' : cloud === 'gcp' ? 'project' : 'subscription'}` }).first().click();
  await expect(page.locator('#drawer')).toHaveClass(/on/);
  await page.locator('#a-name').fill(name);
  await page.locator('#drawer').getByRole('button', { name: /^Create/ }).click();
  await expect(page.locator('#drawer')).not.toHaveClass(/on/);
  await expect(page.locator('tr', { hasText: name })).toBeVisible();
}

async function rename(page, name, to) {
  await page.locator('tr', { hasText: name }).getByRole('button', { name: /^Actions for/ }).click();
  await page.getByRole('menuitem', { name: /Rename/ }).click();
  await expect(page.locator('#a-rename')).toBeFocused();
  await page.locator('#a-rename').fill(to);
  await page.locator('#drawer').getByRole('button', { name: 'Save' }).click();
  await expect(page.locator('tr', { hasText: to })).toBeVisible();
  await expect(page.locator('td.name a', { hasText: name })).toHaveCount(0); // the id of a Google project still holds the old name
}

test('AWS: create, a refused create, rename, IAM mode, close, use this account', async ({ page }) => {
  const name = `a-${run}-aws`;
  await create(page, 'aws', name);

  // a name that is taken keeps the API's message in the drawer
  await page.getByRole('link', { name: 'Create account' }).first().click();
  await page.locator('#a-name').fill(name);
  await page.locator('#drawer').getByRole('button', { name: /^Create/ }).click();
  await expect(page.locator('#drawer .flash')).toContainText('already named');
  await page.keyboard.press('Escape');

  await rename(page, name, renamed(name));

  await expect(page.locator('#toast')).toContainText('Renamed'); // the toast of a finished form comes a moment after the swap
  const row = page.locator('tr', { hasText: renamed(name) });
  await row.locator('select[name=iam]').selectOption('strict');
  await expect(page.locator('#toast')).toContainText('IAM mode: strict');
  await page.reload();
  await expect(page.locator('tr', { hasText: renamed(name) }).locator('select[name=iam]')).toHaveValue('strict');

  // use this account: the scope changes and the page goes Home
  await page.locator('tr', { hasText: renamed(name) }).getByRole('button', { name: /^Actions for/ }).click();
  await page.getByRole('menuitem', { name: 'Use this account' }).click();
  await expect(page).toHaveURL(/\/_pogi\/$/);
  await page.goto('/_pogi/accounts');
  await expect(page.locator('tr', { hasText: renamed(name) }).getByText('Current')).toBeVisible();

  // close: a dialog names the account and what happens, and the row moves to the bottom as Closed
  await page.locator('tr', { hasText: renamed(name) }).getByRole('button', { name: /^Actions for/ }).click();
  await page.getByRole('menuitem', { name: /^Close/ }).click();
  const dlg = page.locator('#confirm');
  await expect(dlg).toContainText(renamed(name));
  await expect(dlg).toContainText('suspends');
  await dlg.getByRole('button', { name: 'Close' }).click();
  const closed = page.locator('tr', { hasText: renamed(name) });
  await expect(closed.getByText('Closed')).toBeVisible();
  await closed.getByRole('button', { name: /^Actions for/ }).click();
  await expect(page.getByRole('menuitem', { name: /Reopen|Undelete|Enable/ })).toHaveCount(0); // AWS has no reopen
});

test('the default account has no Close action', async ({ page }) => {
  await page.goto('/_pogi/accounts');
  await page.locator('tr', { hasText: '000000000000' }).first().getByRole('button', { name: /^Actions for/ }).click();
  await expect(page.getByRole('menuitem', { name: /^Close/ })).toHaveCount(0);
});

test('Google Cloud: create and rename a project, then close and undelete it', async ({ page }) => {
  const name = `a-${run}-gcp`;
  await create(page, 'gcp', name);
  await rename(page, name, renamed(name));
  await page.locator('tr', { hasText: renamed(name) }).getByRole('button', { name: /^Actions for/ }).click();
  await page.getByRole('menuitem', { name: /^Close/ }).click();
  await expect(page.locator('#confirm')).toContainText('pending deletion');
  await page.locator('#confirm').getByRole('button', { name: 'Close' }).click();
  const row = page.locator('tr', { hasText: renamed(name) });
  await expect(row.getByText('Closed')).toBeVisible();
  await row.getByRole('button', { name: /^Actions for/ }).click();
  await page.getByRole('menuitem', { name: 'Undelete' }).click();
  await expect(page.locator('tr', { hasText: renamed(name) }).getByText('Active')).toBeVisible();
});

test('Azure: create and rename a subscription', async ({ page }) => {
  const name = `a-${run}-az`;
  await create(page, 'azure', name);
  await rename(page, name, renamed(name));
});

test('the account drawer shows credentials for the account', async ({ page }) => {
  await page.goto('/_pogi/accounts');
  await page.locator('tr', { hasText: '000000000000' }).first().getByRole('link', { name: 'pogi' }).click();
  await expect(page.locator('#drawer #env-aws')).toContainText('export AWS_ACCESS_KEY_ID=000000000000');
});
