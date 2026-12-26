import { test, expect, type BrowserContext, type Page } from '@playwright/test';

// The whole hub in a real browser: Telegram and passkey logins, per-app login methods, step-up,
// denial, logout everywhere, enrollment by link on another device, and the admin UI. The tests
// share one database and run in order. Every page is watched for CSP violations.

const HUB = 'http://localhost:4455';
const TG = 'http://127.0.0.1:4454';
const app = {
	tg: 'http://127.0.0.1:4461', // Telegram only: Alice, Bob
	pk: 'http://127.0.0.1:4462', // passkey only: Alice, Bob, Carol
	both: 'http://127.0.0.1:4463', // either: group club (Alice)
	closed: 'http://127.0.0.1:4464' // Telegram only: Bob
};

const violations: string[] = [];

/** SCREENSHOTS=dir saves the admin UI's pages there, for a look by eye. */
async function shot(page: Page, name: string) {
	if (process.env.SCREENSHOTS) await page.screenshot({ path: `${process.env.SCREENSHOTS}/${name}.png`, fullPage: true });
}

function watch(page: Page) {
	page.on('console', (msg) => {
		const text = msg.text();
		if (/Content Security Policy|Refused to (load|execute|apply|connect)/i.test(text)) violations.push(`${page.url()}: ${text}`);
	});
	page.on('pageerror', (err) => violations.push(`${page.url()}: ${err.message}`));
}

/** Chromium's virtual authenticator answers passkey prompts itself, with user verification. */
async function withPasskeys(context: BrowserContext, page: Page) {
	const cdp = await context.newCDPSession(page);
	await cdp.send('WebAuthn.enable');
	await cdp.send('WebAuthn.addVirtualAuthenticator', {
		options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true }
	});
}

async function device(context: BrowserContext) {
	const page = await context.newPage();
	watch(page);
	await withPasskeys(context, page);
	return page;
}

/** The app's page after a login: who it says, and how they proved it. */
async function expectIn(page: Page, origin: string, sub: string, amr: string) {
	await expect(page).toHaveURL(`${origin}/`);
	await expect(page.locator('#who')).toHaveAttribute('data-sub', sub);
	await expect(page.locator('#who')).toHaveAttribute('data-amr', amr);
}

async function botMessages(page: Page): Promise<string[]> {
	const res = await page.request.get(`${TG}/bot-messages`);
	return res.json();
}

test.describe.serial('login hub', () => {
	let alice: Page;
	let aliceContext: BrowserContext;
	let telegramScreens = 0;

	test.beforeAll(async ({ browser }) => {
		aliceContext = await browser.newContext();
		alice = await device(aliceContext);
		alice.on('request', (r) => {
			if (r.isNavigationRequest() && r.url().startsWith(`${TG}/auth`)) telegramScreens++;
		});
	});

	test.afterAll(async () => {
		await aliceContext.close();
		expect(violations, 'CSP violations or page errors').toEqual([]);
	});

	test('Telegram login on a Telegram-only app', async () => {
		await alice.goto(app.tg);
		await alice.locator('#login').click();
		await expect(alice).toHaveURL(/127\.0\.0\.1:4454\/auth/);
		await alice.getByRole('link', { name: 'Sign in as Alice Telegram' }).click();
		await expectIn(alice, app.tg, 'Alice', 'telegram');
		expect(telegramScreens).toBe(1);
	});

	test('a second app opens without the Telegram screen', async () => {
		await alice.goto(app.both);
		await alice.locator('#login').click();
		await expectIn(alice, app.both, 'Alice', 'telegram');
		expect(telegramScreens).toBe(1);
	});

	test('an app she is not allowed in says so, and the bot tells the admin', async () => {
		await alice.goto(app.closed);
		await alice.locator('#login').click();
		await expect(alice.getByRole('heading', { name: 'No access' })).toBeVisible();
		await expect(alice.getByText('“Closed App”')).toBeVisible();
		await expect.poll(async () => (await botMessages(alice)).join('\n')).toContain('Closed App');
	});

	test('a passkey-only app asks for a passkey she does not have yet', async () => {
		await alice.goto(app.pk);
		await alice.locator('#login').click();
		await expect(alice.getByRole('heading', { name: 'Passkey needed' })).toBeVisible();
	});

	test('the admin cannot add a passkey after Telegram alone', async () => {
		await alice.goto(HUB);
		await alice.getByRole('link', { name: 'Add a passkey on this device' }).click();
		await expect(alice.getByRole('heading', { name: "Confirm it's you" })).toBeVisible();
		await expect(alice.getByRole('button', { name: 'Create passkey' })).toHaveCount(0);
		await shot(alice, 'enroll-confirm');
	});

	test('she adds a passkey with the link from the log', async () => {
		const log = await (await alice.request.get(`${TG}/hub-log`)).text();
		await alice.goto(log.match(/Make one here .*: (http\S+)/)![1]);
		await alice.getByLabel('Name this device').fill('Chrome');
		await alice.getByRole('button', { name: 'Create passkey' }).click();
		await expect(alice.getByText('Done: the passkey is saved')).toBeVisible();
		await expect.poll(async () => (await botMessages(alice)).join('\n')).toContain('New passkey: Alice (“Chrome”');
	});

	test('now the passkey-only app opens silently, with both proofs', async () => {
		await alice.goto(app.pk);
		await alice.locator('#login').click();
		await expectIn(alice, app.pk, 'Alice', 'telegram,passkey');
	});

	test('logout everywhere asks first, then every app needs a login again', async () => {
		await alice.goto(app.tg);
		await alice.locator('#logout').click();
		await expect(alice.getByRole('heading', { name: 'Sign out everywhere?' })).toBeVisible();
		await alice.getByRole('button', { name: 'Sign out everywhere' }).click();
		await expect(alice).toHaveURL(`${app.tg}/`);
		await expect(alice.locator('#anon')).toBeVisible();

		// the hub forgot her
		await alice.goto(HUB);
		await expect(alice.getByRole('heading', { name: 'One sign-in for every site' })).toBeVisible();

		// other apps keep their own sessions until they re-check; end this one to see the hub ask
		await aliceContext.clearCookies({ name: 'rp_session_both-app' });
		await alice.goto(app.both);
		await alice.locator('#login').click();
		await expect(alice.getByRole('heading', { name: 'Sign in to “Both App”' })).toBeVisible();
		await expect(alice.getByRole('link', { name: 'Sign in with Telegram' })).toBeVisible();
		await expect(alice.getByRole('link', { name: 'Sign in with a passkey' })).toBeVisible();
	});

	test('passkey login from the chooser', async () => {
		await alice.getByRole('link', { name: 'Sign in with a passkey' }).click();
		await expect(alice.getByRole('heading', { name: 'Sign in with a passkey' })).toBeVisible();
		await alice.getByRole('button', { name: 'Sign in with a passkey' }).click();
		await expectIn(alice, app.both, 'Alice', 'passkey');
	});

	test('a Telegram-only app asks for Telegram on top of the passkey', async () => {
		await alice.goto(app.tg);
		await alice.locator('#login').click();
		await expect(alice.getByText('needs a sign-in with Telegram')).toBeVisible();
		await alice.getByRole('link', { name: 'Sign in with Telegram' }).click();
		await alice.getByRole('link', { name: 'Sign in as Alice Telegram' }).click();
		await expectIn(alice, app.tg, 'Alice', 'telegram,passkey');
	});

	test('signed in with a passkey, the hub offers to add another', async () => {
		await alice.goto(`${HUB}/enroll`);
		await expect(alice.getByRole('button', { name: 'Create passkey' })).toBeVisible();
	});

	let carolLink = '';

	test('admin UI: people, a passkey link, a new person, groups, apps, the audit log', async () => {
		await alice.goto(`${HUB}/admin`);
		await expect(alice.getByRole('heading', { name: 'People' })).toBeVisible();
		for (const name of ['Alice', 'Bob', 'Carol']) await expect(alice.getByRole('article', { name })).toBeVisible();
		await expect(alice.getByRole('article', { name: 'Alice' }).getByText('🔑 Chrome')).toBeVisible();

		const carol = alice.getByRole('article', { name: 'Carol' });
		await carol.getByRole('button', { name: 'Passkey link' }).click();
		const link = carol.locator('.success .mono');
		await expect(link).toContainText(`${HUB}/enroll?t=`);
		carolLink = (await link.textContent())!.trim();

		await alice.getByLabel('Key').fill('Erin');
		await alice.getByLabel('Name', { exact: true }).last().fill('Erin');
		await alice.getByRole('button', { name: 'Add', exact: true }).click();
		await expect(alice.getByRole('article', { name: 'Erin' })).toBeVisible();

		// a bad Telegram id is refused, with the hub's message
		const erin = alice.getByRole('article', { name: 'Erin' });
		await erin.getByRole('button', { name: 'Edit' }).click();
		await erin.getByLabel('Telegram id').fill('@erin');
		await erin.getByRole('button', { name: 'Save' }).click();
		await expect(alice.getByRole('alert')).toContainText('A Telegram id is a number');
		await erin.getByRole('button', { name: 'Cancel' }).click();
		await expect(alice.getByRole('alert')).toHaveCount(0);

		await shot(alice, 'admin-people');
		await alice.getByRole('link', { name: 'Groups' }).click();
		await expect(alice).toHaveURL(`${HUB}/admin/groups`);
		const club = alice.getByRole('article', { name: 'club' });
		await club.getByLabel('Bob').check();
		await expect(club.getByText('2 people')).toBeVisible();

		await alice.getByRole('link', { name: 'Apps' }).click();
		for (const name of ['Telegram App', 'Passkey App', 'Both App', 'Closed App']) await expect(alice.getByRole('article', { name })).toBeVisible();

		await shot(alice, 'admin-apps');
		await alice.getByRole('link', { name: 'Audit log' }).click();
		await expect(alice.getByRole('cell', { name: 'group members' })).toBeVisible();
		await shot(alice, 'admin-audit');
		await expect(alice.getByRole('cell', { name: 'person add' })).toBeVisible();

		// a deep link loads the app too
		await alice.goto(`${HUB}/admin/apps`);
		await expect(alice.getByRole('heading', { name: 'Apps' })).toBeVisible();
	});

	test('Carol enrolls with the link on her own device and is in', async ({ browser }) => {
		const context = await browser.newContext();
		const carol = await device(context);
		await carol.goto(carolLink);
		await expect(carol.getByText('For Carol')).toBeVisible();
		await shot(carol, 'enroll');
		await carol.getByLabel('Name this device').fill("Carol's phone");
		await carol.getByRole('button', { name: 'Create passkey' }).click();
		await expect(carol.getByText('Done: the passkey is saved')).toBeVisible();

		await carol.goto(app.pk);
		await carol.locator('#login').click();
		await expectIn(carol, app.pk, 'Carol', 'passkey');

		// the link worked once
		await carol.goto(carolLink);
		await expect(carol.getByRole('heading', { name: "This link doesn't work" })).toBeVisible();
		await context.close();
	});

	test('Bob, now in the club, opens the app that accepts either', async ({ browser }) => {
		const context = await browser.newContext();
		const bob = await device(context);
		await bob.goto(app.both);
		await bob.locator('#login').click();
		await bob.getByRole('link', { name: 'Sign in with Telegram' }).click();
		await bob.getByRole('link', { name: 'Sign in as Bob Telegram' }).click();
		await expectIn(bob, app.both, 'Bob', 'telegram');
		// and the admin UI is not for him
		const res = await bob.goto(`${HUB}/admin`);
		expect(res?.status()).toBe(403);
		await context.close();
	});

	/** The admin makes a registration link for the club, and it is read off the page. */
	async function registrationLink() {
		await alice.goto(`${HUB}/admin`);
		const card = alice.getByRole('region', { name: 'Registration link' });
		await card.getByLabel('club').check();
		await card.getByRole('button', { name: 'Make link' }).click();
		const link = card.locator('.success .mono');
		await expect(link).toContainText(`${HUB}/register?t=`);
		await expect(card.getByText('Not used yet')).toBeVisible();
		await shot(alice, 'admin-registration-link');
		return (await link.textContent())!.trim();
	}

	test('someone new registers with a link and Telegram, and is in', async ({ browser }) => {
		const link = await registrationLink();
		const context = await browser.newContext();
		const faina = await device(context);
		await faina.goto(link);
		await shot(faina, 'register');
		await faina.getByRole('link', { name: 'Register with Telegram' }).click();
		await faina.getByRole('link', { name: 'Sign in as Фаина Telegram' }).click();
		await expect(faina.getByLabel('Your name')).toHaveValue('Фаина Telegram');
		await shot(faina, 'register-telegram');
		await faina.getByLabel('Your name').fill('Фаина');
		await faina.getByRole('button', { name: 'Register' }).click();
		await expect(faina.getByRole('heading', { name: "You're registered" })).toBeVisible();
		await shot(faina, 'registered');
		await expect.poll(async () => (await botMessages(faina)).join('\n')).toContain('Registered: Фаина');

		await faina.goto(app.both);
		await faina.locator('#login').click();
		await expect(faina.locator('#who')).toHaveAttribute('data-sub', /^faina-[0-9a-f]{8}$/);

		// the link worked once
		const other = await browser.newContext();
		const late = await device(other);
		await late.goto(link);
		await expect(late.getByRole('heading', { name: "This link doesn't work" })).toBeVisible();
		await other.close();
		await context.close();
	});

	test('someone new registers with a link and a passkey, and is in', async ({ browser }) => {
		const link = await registrationLink();
		const context = await browser.newContext();
		const gina = await device(context);
		await gina.goto(link);
		await gina.getByRole('button', { name: 'Register with a passkey' }).click();
		await expect(gina.getByRole('status')).toHaveText('Enter your name first');
		await gina.getByLabel('Your name').fill('Gina');
		await gina.getByRole('button', { name: 'Register with a passkey' }).click();
		await expect(gina.getByRole('heading', { name: "You're registered" })).toBeVisible();
		await gina.goto(app.both);
		await gina.locator('#login').click();
		await expect(gina.locator('#who')).toHaveAttribute('data-sub', /^Gina-[0-9a-f]{8}$/);
		await context.close();

		await alice.goto(`${HUB}/admin`);
		await expect(alice.getByRole('article', { name: 'Gina' })).toBeVisible();
		await expect(alice.getByText('Not used yet')).toHaveCount(0);
	});

	test('no registration without a link', async () => {
		await alice.goto(`${HUB}/register`);
		await expect(alice.getByRole('heading', { name: "This link doesn't work" })).toBeVisible();
	});

	test('a Telegram account the hub does not know is refused everywhere', async ({ browser }) => {
		const context = await browser.newContext();
		const dave = await device(context);
		await dave.goto(app.tg);
		await dave.locator('#login').click();
		await dave.getByRole('link', { name: 'Sign in as Dave Telegram' }).click();
		await expect(dave.getByRole('heading', { name: 'No access' })).toBeVisible();
		await expect.poll(async () => (await botMessages(dave)).join('\n')).toContain('Not in the hub');
		await context.close();
	});
});
