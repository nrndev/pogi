// The IAM center: every tab of every cloud, create and delete, attach and detach, simulate, decisions cut by scope,
// the tabs from the keyboard, and a secret shown once. Each test starts from empty IAM, directory and Google state.
import { test, expect, origin } from './helpers.mjs';

const aws = 'arn:aws:iam::000000000000';
const tabs = ['Identities', 'Access', 'Simulate', 'Decisions', 'Record and generate'];

test.beforeEach(async () => {
  for (const svc of ['iam', 'gcpiam', 'graph']) {
    const r = await fetch(`${origin}/_pogi/api/reset?service=${svc}`, { method: 'POST' });
    if (!r.ok) throw new Error(`reset ${svc}: ${r.status}`);
  }
  await fetch(`${origin}/_pogi/api/accounts/000000000000`, { method: 'PATCH', body: JSON.stringify({ iam: 'default' }) });
});

async function confirm(page) {
  await page.locator('#confirm').getByRole('button', { name: /^(Delete|Remove|Confirm)/ }).click();
}

for (const [cloud, label] of [['aws', 'AWS'], ['gcp', 'Google Cloud'], ['azure', 'Azure']]) {
  test(`${label}: every tab renders`, async ({ page }) => {
    for (const [i, name] of tabs.entries()) {
      const id = ['identities', 'access', 'simulate', 'decisions', 'generate'][i];
      await page.goto(`/_pogi/iam?c=${cloud}&tab=${id}`);
      const bar = page.getByRole('tablist', { name: 'IAM center' });
      await expect(bar.getByRole('tab')).toHaveText(tabs);
      await expect(bar.getByRole('tab', { name, exact: true })).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('main .flash')).toHaveCount(0);
    }
  });
}

test('the tabs work from the keyboard', async ({ page }) => {
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  const bar = page.getByRole('tablist', { name: 'IAM center' });
  await bar.getByRole('tab', { name: 'Access' }).focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/tab=access/);
  await expect(bar.getByRole('tab', { name: 'Access' })).toHaveAttribute('aria-selected', 'true');
  await bar.getByRole('tab', { name: 'Decisions' }).focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/tab=decisions/);
  // the create form is reachable and sendable without a mouse
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  await page.getByLabel('Name', { exact: false }).first().focus();
  await page.keyboard.type('kbd');
  await page.keyboard.press('Enter');
  await expect(page.locator('td.name', { hasText: 'kbd' })).toBeVisible();
});

test('AWS: create a user, a refused create, a delete that asks first', async ({ page }) => {
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  await page.locator('#u-name').fill('ci');
  await page.getByRole('button', { name: 'Create user' }).click();
  await expect(page.locator('td.name', { hasText: 'ci' })).toBeVisible();
  await expect(page.locator('tr', { hasText: 'ci' })).toContainText(`${aws}:user/ci`);

  // the same name again: the cloud's own error, on the page
  await page.locator('#u-name').fill('ci');
  await page.getByRole('button', { name: 'Create user' }).click();
  await expect(page.locator('main .flash')).toContainText('EntityAlreadyExists');

  // a role with a trust policy that is not JSON
  await page.locator('#r-name').fill('app');
  await page.locator('#r-trust').fill('{nope');
  await page.getByRole('button', { name: 'Create role' }).click();
  await expect(page.locator('main .flash')).toContainText('MalformedPolicyDocument');

  // cancelling the confirm keeps the user, confirming deletes it
  await page.getByRole('button', { name: 'Delete ci' }).click();
  await expect(page.locator('#confirm')).toContainText('Delete user ci');
  await page.locator('#confirm').getByRole('button', { name: 'Cancel' }).click();
  await expect(page.locator('td.name', { hasText: 'ci' })).toBeVisible();
  await page.getByRole('button', { name: 'Delete ci' }).click();
  await confirm(page);
  await expect(page.locator('td.name', { hasText: 'ci' })).toHaveCount(0);
});

test('AWS: a key is shown once, and a user with a key cannot be deleted', async ({ page }) => {
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  await page.locator('#u-name').fill('ci');
  await page.getByRole('button', { name: 'Create user' }).click();
  await page.locator('td.name a', { hasText: 'ci' }).click();
  await page.getByRole('button', { name: 'New access key' }).click();
  const card = page.getByRole('region', { name: /Access key for ci/ });
  await expect(card).toContainText('only time the secret is shown');
  await expect(card.getByRole('button', { name: 'Copy' })).toHaveCount(2);
  const secret = (await card.locator('pre').nth(1).textContent()).trim();
  expect(secret.length).toBeGreaterThan(20);
  expect(page.url()).not.toContain(secret);
  const keyId = (await card.locator('pre').first().textContent()).trim();

  // a reload shows the key, but not the secret
  await page.reload();
  await expect(page.locator('main')).toContainText(keyId);
  await expect(page.locator('main')).not.toContainText(secret);
  await expect(page.locator('main')).not.toContainText('only time the secret is shown');
  // the request log keeps no secret either
  const log = await (await fetch(`${origin}/_pogi/api/requests?limit=200`)).text();
  expect(log).not.toContain(secret);

  // the cloud refuses to delete a user that still has a key
  await page.getByRole('button', { name: 'Delete ci', exact: true }).click();
  await confirm(page);
  await expect(page.locator('#toast')).toContainText('DeleteConflict');
  await page.getByRole('button', { name: `Delete key ${keyId}` }).click();
  await confirm(page);
  await expect(page.locator('main')).not.toContainText(keyId);
  await page.getByRole('button', { name: 'Delete ci', exact: true }).click();
  await confirm(page);
  await expect(page.locator('td.name', { hasText: 'ci' })).toHaveCount(0);
});

test('AWS: attach and detach a managed policy, then simulate allowed and denied', async ({ page }) => {
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  await page.locator('#u-name').fill('ci');
  await page.getByRole('button', { name: 'Create user' }).click();
  await expect(page.locator('td.name', { hasText: 'ci' })).toBeVisible();

  const sim = `/_pogi/iam?c=aws&tab=simulate&identity=${encodeURIComponent(`${aws}:user/ci`)}&action=sqs:SendMessage&resource=*`;
  await page.goto(sim);
  await expect(page.locator('#sim-decision')).toHaveText('Denied');

  await page.goto('/_pogi/iam?c=aws&tab=access');
  await expect(page.getByText('Nothing yet')).toBeVisible();
  await page.locator('#g-role').fill('arn:aws:iam::aws:policy/AmazonSQSFullAccess');
  await page.getByRole('button', { name: 'Attach', exact: true }).click();
  await expect(page.locator('td.name', { hasText: 'AmazonSQSFullAccess' })).toBeVisible();

  await page.goto(sim);
  await expect(page.locator('#sim-decision')).toHaveText('Allowed');
  await expect(page.locator('main')).toContainText('Decided by');
  // the answer is in the address: it reloads the same
  await page.reload();
  await expect(page.locator('#sim-decision')).toHaveText('Allowed');

  await page.goto('/_pogi/iam?c=aws&tab=access');
  await page.getByRole('button', { name: 'Detach AmazonSQSFullAccess' }).click();
  await confirm(page);
  await expect(page.getByText('Nothing yet')).toBeVisible();
  await page.goto(sim);
  await expect(page.locator('#sim-decision')).toHaveText('Denied');

  // a bad question is an inline error, not a blank page
  await page.goto(`${sim}&ctx=nonsense`);
  await expect(page.locator('main .flash')).toContainText('key=value');
});

test('AWS: decisions follow the console account', async ({ page }) => {
  await fetch(`${origin}/_pogi/api/accounts/000000000000`, { method: 'PATCH', body: JSON.stringify({ iam: 'soft' }) });
  await page.goto('/_pogi/iam?c=aws&tab=identities');
  await page.locator('#u-name').fill('ci');
  await page.getByRole('button', { name: 'Create user' }).click();
  await page.locator('td.name a', { hasText: 'ci' }).click();
  await page.getByRole('button', { name: 'New access key' }).click();
  const keyId = (await page.getByRole('region', { name: /Access key for ci/ }).locator('pre').first().textContent()).trim();
  const r = await fetch(`${origin}/`, { method: 'POST', body: JSON.stringify({ QueueName: 'denied-q' }), headers: {
    'Content-Type': 'application/x-amz-json-1.0', 'X-Amz-Target': 'AmazonSQS.CreateQueue',
    Authorization: `AWS4-HMAC-SHA256 Credential=${keyId}/20260101/us-east-1/sqs/aws4_request, SignedHeaders=host, Signature=x` } });
  expect(r.status).toBeLessThan(300); // soft mode: allowed, and logged

  await page.goto('/_pogi/iam?c=aws&tab=decisions');
  await expect(page.locator('tr', { hasText: 'CreateQueue' })).toContainText('deny');
  await expect(page.locator('tr', { hasText: 'CreateQueue' })).toContainText('user/ci');

  // another account sees none of it
  await page.locator('#scopeBtn').click();
  await page.locator('#sc-account').fill('123456789012');
  await page.getByRole('button', { name: 'Apply' }).click();
  await page.goto('/_pogi/iam?c=aws&tab=decisions');
  await expect(page.getByText('No decisions yet')).toBeVisible();
});

test('Google Cloud: a service account with a key, a user, a binding and a simulation', async ({ page }) => {
  await page.goto('/_pogi/iam?c=gcp&tab=identities');
  await page.locator('#s-name').fill('orders');
  await page.getByRole('button', { name: 'Create service account' }).click();
  await expect(page.locator('td.name', { hasText: 'orders@pogi.iam.gserviceaccount.com' })).toBeVisible();
  await page.locator('#gu-email').fill('alice@example.com');
  await page.getByRole('button', { name: 'Create user' }).click();
  await expect(page.locator('td.name', { hasText: 'alice@example.com' })).toBeVisible();

  await page.locator('td.name a', { hasText: 'orders@' }).click();
  await page.getByRole('button', { name: 'New key' }).click();
  const card = page.getByRole('region', { name: /Key for orders/ });
  await expect(card).toContainText('only time the key file is shown');
  await expect(card).toContainText('private_key');
  await page.reload();
  await expect(page.locator('main')).not.toContainText('private_key');

  await page.goto('/_pogi/iam?c=gcp&tab=access&identity=' + encodeURIComponent('user:alice@example.com'));
  await page.locator('#g-role').fill('roles/nonsense.role');
  await page.getByRole('button', { name: 'Add binding' }).click();
  await expect(page.locator('main .flash')).toContainText('roles/nonsense.role');
  await page.locator('#g-role').fill('roles/pubsub.publisher');
  await page.locator('#g-cond').fill('request.time < timestamp("2099-01-01T00:00:00Z")');
  await page.getByRole('button', { name: 'Add binding' }).click();
  await expect(page.locator('td.name', { hasText: 'roles/pubsub.publisher' })).toBeVisible();

  const sim = '/_pogi/iam?c=gcp&tab=simulate&identity=' + encodeURIComponent('user:alice@example.com') + '&action=pubsub.topics.publish&resource=projects/pogi/topics/t';
  await page.goto(sim);
  await expect(page.locator('#sim-decision')).toHaveText('Allowed');
  await page.goto(sim + '&time=2100-01-01T00:00:00Z');
  await expect(page.locator('#sim-decision')).toHaveText('Denied');

  await page.goto('/_pogi/iam?c=gcp&tab=access&identity=' + encodeURIComponent('user:alice@example.com'));
  await page.getByRole('button', { name: 'Detach roles/pubsub.publisher' }).click();
  await confirm(page);
  await expect(page.getByText('Nothing yet')).toBeVisible();
});

test('Azure: a group with a member, a service principal secret, a role and a simulation', async ({ page }) => {
  await page.goto('/_pogi/iam?c=azure&tab=identities');
  await page.locator('#au-upn').fill('alice@pogi.onmicrosoft.com');
  await page.getByRole('button', { name: 'Create user' }).click();
  await expect(page.locator('td.name', { hasText: 'alice@pogi.onmicrosoft.com' })).toBeVisible();
  await page.locator('#ag-name').fill('ops');
  await page.getByRole('button', { name: 'Create group' }).click();
  await expect(page.locator('td.name', { hasText: /^ops$/ })).toBeVisible();
  await page.locator('#sp-name').fill('deployer');
  await page.getByRole('button', { name: 'Create service principal' }).click();
  const card = page.getByRole('region', { name: /Service principal deployer/ });
  await expect(card).toContainText('only time the client secret is shown');
  const secret = (await card.locator('pre').nth(2).textContent()).trim();
  expect(secret.length).toBeGreaterThan(10);
  await page.reload();
  await expect(page.locator('main')).not.toContainText(secret);

  await page.locator('td.name a', { hasText: /^ops$/ }).click();
  await page.locator('#m-add').selectOption({ label: 'User · alice@pogi.onmicrosoft.com' });
  await page.getByRole('button', { name: 'Add to group' }).click();
  await expect(page.locator('main')).toContainText('alice@pogi.onmicrosoft.com');

  await page.goto('/_pogi/iam?c=azure&tab=identities');
  await page.locator('td.name a', { hasText: /^ops$/ }).click();
  await expect(page).toHaveURL(/identity=/);
  const group = new URL(page.url()).searchParams.get('identity');
  await page.goto(`/_pogi/iam?c=azure&tab=access&identity=${group}`);
  await page.locator('#g-role').fill('Reader');
  await page.getByRole('button', { name: 'Assign' }).click();
  await expect(page.locator('td.name', { hasText: 'Reader' })).toBeVisible();

  await page.goto('/_pogi/iam?c=azure&tab=identities');
  await page.locator('td.name a', { hasText: 'alice@pogi.onmicrosoft.com' }).click();
  await expect(page).toHaveURL(/identity=/);
  const user = new URL(page.url()).searchParams.get('identity');
  await page.goto(`/_pogi/iam?c=azure&tab=access&identity=${user}`);
  await expect(page.locator('tr', { hasText: 'Reader' })).toContainText('group ops');
  await page.goto(`/_pogi/iam?c=azure&tab=simulate&identity=${user}&action=Microsoft.Storage/storageAccounts/read&resource=/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg`);
  await expect(page.locator('#sim-decision')).toHaveText('Allowed');
  await expect(page.locator('main')).toContainText('through group ops');
});
