/**
 * The session of the BUILT package in a real browser: sign-in, renewal, CSRF, sign-out and a page
 * reload. The cookies are the browser's own, `HttpOnly` included, so nothing here can pass because
 * a test double made a token readable.
 *
 *   wasm-pack build --target web    --out-dir pkg-web --release        (in axiam-sdk-wasm)
 *   wasm-pack build tests/opaque-server --target nodejs --out-dir pkg --dev
 *   cd tests/browser && npm ci --ignore-scripts && npx playwright install chromium && npm test
 *
 * AXIAM_WASM_PKG names another build of the package (default ../../pkg-web).
 *
 * Against a real server instead of the stub, which runs every test but the ones marked `stubOnly`:
 *
 *   AXIAM_BROWSER_TEST_URL                          its base URL, http or https
 *   AXIAM_BROWSER_TEST_ORG, _TENANT                 slugs
 *   AXIAM_BROWSER_TEST_USER, _PASSWORD              an account without a second factor
 *   AXIAM_BROWSER_TEST_OTHER_USER, _OTHER_PASSWORD  another one, in the same tenant
 *   AXIAM_BROWSER_TEST_RESOURCE                     a resource UUID the first may `documents:read`
 *   AXIAM_BROWSER_TEST_MFA_USER, _MFA_PASSWORD, _MFA_SECRET   optional: base32 TOTP secret
 *   AXIAM_BROWSER_TEST_PAGE_PORT                    default 4173: http://localhost:<port> must be on
 *                                                   the server's CORS list
 */
import { after, afterEach, before, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startGateway } from './gateway.mjs';
import { startStub } from './stub-server.mjs';
import { totp } from './totp.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const here = (path) => fileURLToPath(new URL(path, import.meta.url));

const env = (name) => process.env[`AXIAM_BROWSER_TEST_${name}`];
const real = env('URL');
const stubOnly = { skip: real && 'needs the stub' };
const READ = 'documents:read';
const REFRESH = '/api/v1/auth/refresh';
const LOGIN = '/api/v1/auth/login';
const LOGOUT = '/api/v1/auth/logout';
const CHECK = '/api/v1/authz/check';
const ME = '/api/v1/auth/me';

let stub;
let account;
/** Serves the page, and the API on the page's own origin. */
let site;
/** The API on another origin of the same site. */
let api;
let browser;
let context;
let page;

before(async () => {
  const pagePort = Number(env('PAGE_PORT') ?? (real ? 4173 : 0));
  const pkgDir = process.env.AXIAM_WASM_PKG ?? here('../../pkg-web');
  const allowedOrigins = [];
  let upstream = real;
  if (real) {
    account = {
      org: env('ORG'),
      tenant: env('TENANT'),
      resource: env('RESOURCE'),
      user: { username: env('USER'), password: env('PASSWORD') },
      other: { username: env('OTHER_USER'), password: env('OTHER_PASSWORD') },
      mfa: env('MFA_USER') && { username: env('MFA_USER'), password: env('MFA_PASSWORD'), totpSecret: env('MFA_SECRET') },
    };
  } else {
    stub = await startStub({ allowedOrigins, opaque: require('../opaque-server/pkg/axiam_opaque_test_server.js') });
    ({ account, url: upstream } = stub);
  }
  site = await startGateway({ upstream, pkgDir, port: pagePort });
  api = await startGateway({ upstream, pkgDir });
  allowedOrigins.push(site.origin);
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  site?.close();
  api?.close();
  stub?.close();
});

/** Load the package in the page; the clients of an earlier load are gone, the cookies are not. */
async function load() {
  await page.goto(site.origin);
  await page.evaluate(async () => {
    const sdk = await import('/pkg/axiam_sdk_wasm.js');
    await sdk.default();
    window.sdk = sdk;
    window.pending = {};
  });
}

beforeEach(async () => {
  context = await browser.newContext();
  page = await context.newPage();
  await load();
});

afterEach(async () => {
  // Whatever a test left signed in ends here, at a real server too.
  await context.close();
  site.reset();
  api.reset();
});

/** `new AxiamWasmClient(...)` as `window[name]`. */
const connect = (name = 'client', base = site.origin) =>
  page.evaluate(([n, ...args]) => void (window[n] = new window.sdk.AxiamWasmClient(...args)), [name, base, account.org, account.tenant]);

/** Call a method in the page: `{ value }`, or `{ error }` with the message. */
const call = (method, ...args) => callOn('client', method, ...args);
const callOn = (name, method, ...args) =>
  page.evaluate(
    async ([n, m, a]) => {
      try {
        return { value: await window[n][m](...a) };
      } catch (err) {
        return { error: String(err?.message ?? err) };
      }
    },
    [name, method, args],
  );

const login = (user = account.user) => call('login', user.username, user.password);
const can = (resource = account.resource) => call('can', READ, resource);

async function signIn(user) {
  const { value, error } = await login(user);
  assert.equal(error, undefined);
  assert.ok(value.sessionId, 'the sign-in names its session');
  return value;
}

/** What the browser holds, `HttpOnly` cookies included. */
async function cookies() {
  const held = await context.cookies([site.origin, `${site.origin}${REFRESH}`]);
  return Object.fromEntries(held.filter((c) => c.name.startsWith('axiam_') && c.value).map((c) => [c.name, c]));
}

const session = async () => ['axiam_access', 'axiam_refresh', 'axiam_csrf'].filter(((held) => (name) => name in held)(await cookies()));

/** The access cookie runs out: the browser drops it, as after its `Max-Age`. */
const expireAccess = () => context.clearCookies({ name: 'axiam_access' });

/** Every cookie of the session runs out, or another tab signed out. */
const endSession = () => context.clearCookies({ name: /^axiam_/ });

/** Run `act` in another tab of the same browser. */
async function inTab(tab, act) {
  const first = page;
  page = tab;
  try {
    return await act();
  } finally {
    page = first;
  }
}

/** Another tab with the package loaded. */
async function openTab() {
  const tab = await context.newPage();
  await inTab(tab, load);
  return tab;
}

/** What a page on another host name sees of the API's cookies: nothing. */
const hideCookies = () =>
  page.evaluate(() => void Object.defineProperty(document, 'cookie', { get: () => '', configurable: true }));

/** Whose session the browser holds, asked without the SDK. */
const whoami = () =>
  page.evaluate(async (path) => {
    const answer = await fetch(path);
    return answer.ok ? (await answer.json()).user.username : answer.status;
  }, ME);

/** One turn of the page's event loop and one of ours, for what is about to be sent to be sent. */
const settle = () => page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));

describe('sign-in', () => {
  test('login opens a session whose token page code cannot read', async () => {
    await connect();
    const result = await signIn();
    assert.equal(result.mfaRequired, false);
    const held = await cookies();
    assert.equal(held.axiam_access.httpOnly, true);
    assert.equal(held.axiam_refresh.httpOnly, true);
    const seen = JSON.stringify(result) + (await page.evaluate(() => document.cookie + JSON.stringify(window.client)));
    assert.equal(seen.includes(held.axiam_access.value), false);
    assert.equal(seen.includes(held.axiam_refresh.value), false);
  });

  test('checks after a sign-in carry the CSRF token', async () => {
    await connect();
    await signIn();
    assert.deepEqual(await can(), { value: true });
    assert.equal((await call('checkAccess', READ, account.resource)).value.allowed, true);
    const batch = await call('batchCheck', [[READ, account.resource], [READ, '00000000-0000-0000-0000-000000000000']]);
    assert.deepEqual(batch.value.map((d) => d.allowed), [true, false]);
    assert.equal(site.calls('/authz/').length, 3);
    assert.ok(site.calls('/authz/').every((entry) => entry.csrfMatches));
  });

  test('a wrong password signs nobody in and leaves the session held alone', async () => {
    await connect();
    await signIn();
    const { error } = await login({ ...account.other, password: `${account.other.password}x` });
    assert.match(error, /authentication/i);
    assert.deepEqual(await can(), { value: true });
    assert.equal(site.calls(REFRESH).length, 0);
  });

  test('a second factor completes the sign-in', { skip: real && !env('MFA_USER') }, async () => {
    await connect();
    const first = await login(account.mfa);
    assert.equal(first.value.mfaRequired, true);
    assert.deepEqual(await session(), []);
    const second = await call('verifyMfa', totp(account.mfa.totpSecret));
    assert.equal(second.error, undefined);
    assert.ok(second.value.sessionId);
    assert.equal(await whoami(), account.mfa.username);
    assert.equal((await can()).error, undefined);
    assert.equal((await call('refresh')).error, undefined);
  });

  test('an OPAQUE sign-in opens the same session', stubOnly, async () => {
    await connect();
    const { user } = account;
    const enrollment = await call('opaqueEnrollment', user.password);
    stub.enrol(user, enrollment.value);
    const { value, error } = await call('loginOpaque', user.username, user.password);
    assert.equal(error, undefined);
    assert.ok(value.sessionId);
    assert.deepEqual(await can(), { value: true });
    await expireAccess();
    assert.deepEqual(await can(), { value: true });
    assert.deepEqual(await call('logout'), { value: undefined });
  });

  test('a sign-in that demands a second factor first says so', async () => {
    await connect();
    const body = JSON.stringify({ mfa_setup_required: true, setup_token: randomBytes(24).toString('hex') });
    site.next(LOGIN, { respond: { status: 403, headers: { 'Content-Type': 'application/json' }, body } });
    const { value } = await login();
    assert.equal(value.mfaSetupRequired, true);
    assert.equal(value.sessionId, undefined);
    assert.equal(JSON.stringify(value).includes(JSON.parse(body).setup_token), false);
  });

  test('a sign-in without an answer is given up, and the next one goes ahead', async () => {
    await page.clock.install();
    await connect();
    const held = site.next(LOGIN, { hold: true });
    const stuck = login();
    await held.seen;
    await page.clock.fastForward(31_000);
    assert.match((await stuck).error, /did not finish in time/);
    await signIn(account.other);
    assert.equal(await whoami(), account.other.username);
    assert.equal((await can()).error, undefined);
    held.release();
  });

  test('a client in a worker, which reads no cookie, keeps its own session', async () => {
    const { user, org, tenant, resource } = account;
    const outcome = await page.evaluate(
      ([args, u, action, id]) => {
        const source = `
          import init, { AxiamWasmClient } from '${args[0]}/pkg/axiam_sdk_wasm.js';
          self.onmessage = async ({ data: [args, u, action, id] }) => {
            try {
              await init();
              const client = new AxiamWasmClient(...args);
              await client.login(u.username, u.password);
              const first = await client.can(action, id);
              await client.refresh();
              const second = await client.can(action, id);
              await client.logout();
              self.postMessage({ first, second });
            } catch (err) {
              self.postMessage({ error: String(err?.message ?? err) });
            }
          };`;
        const worker = new Worker(URL.createObjectURL(new Blob([source], { type: 'text/javascript' })), { type: 'module' });
        return new Promise((resolve) => {
          worker.onmessage = ({ data }) => resolve(data);
          worker.onerror = (event) => resolve({ error: event.message });
          worker.postMessage([args, u, action, id]);
        });
      },
      [[site.origin, org, tenant], { username: user.username, password: user.password }, READ, resource],
    );
    assert.deepEqual(outcome, { first: true, second: true });
    assert.deepEqual(await session(), []);
  });

  test('of two sign-ins the one started last stays', async () => {
    await connect();
    const first = site.next(LOGIN, { hold: true });
    const one = login(account.user);
    await first.seen;
    const two = login(account.other);
    await settle();
    first.release();
    await one;
    assert.equal((await two).error, undefined);
    assert.equal(await whoami(), account.other.username);
    assert.equal((await can()).error, undefined);
  });
});

describe('renewal', () => {
  test('refresh rotates the session and its CSRF token', async () => {
    await connect();
    await signIn();
    const before = await cookies();
    assert.deepEqual(await call('refresh'), { value: undefined });
    const held = await cookies();
    assert.notEqual(held.axiam_access.value, before.axiam_access.value);
    assert.notEqual(held.axiam_csrf.value, before.axiam_csrf.value);
    assert.deepEqual(await can(), { value: true });
    assert.ok(site.calls(CHECK).every((entry) => entry.csrfMatches));
  });

  test('five calls that find the token expired share one refresh', async () => {
    await connect();
    await signIn();
    await expireAccess();
    const answers = await Promise.all(Array.from({ length: 5 }, () => can()));
    assert.deepEqual(answers, Array(5).fill({ value: true }));
    assert.equal(site.calls(REFRESH).length, 1);
  });

  test('a refused refresh is the answer of every waiting call, and is not repeated', async () => {
    await connect();
    await signIn();
    await context.clearCookies({ name: /^axiam_(access|refresh)$/ });
    const held = site.next(REFRESH, { hold: true });
    const calls = Array.from({ length: 5 }, () => can());
    await held.seen;
    await settle();
    held.release();
    for (const { error } of await Promise.all(calls)) assert.match(error, /authentication/i);
    assert.equal(site.calls(REFRESH).length, 1);
    // A later call is a new one: it asks again instead of taking the old answer.
    assert.ok((await can()).error);
    assert.equal(site.calls(REFRESH).length, 2);
  });

  test('a late 401 is replayed on the renewed token, without a second refresh', async () => {
    await connect();
    await signIn();
    await expireAccess();
    const late = site.next(CHECK, { hold: true });
    const check = can();
    await late.seen;
    assert.deepEqual(await call('refresh'), { value: undefined });
    late.release();
    assert.deepEqual(await check, { value: true });
    assert.equal(site.calls(REFRESH).length, 1);
    assert.deepEqual(await call('refresh'), { value: undefined });
    assert.equal(site.calls(REFRESH).length, 2);
  });

  test('a refresh on the wire does not bring the earlier session back', async () => {
    await connect();
    await signIn();
    const held = site.next(REFRESH, { hold: true });
    const refresh = call('refresh');
    await held.seen;
    const next = login(account.other);
    await settle();
    // Its cookies would otherwise be set over the new session's.
    assert.equal(site.calls(LOGIN).length, 1, 'the sign-in waits for the refresh');
    held.release();
    await refresh;
    assert.equal((await next).error, undefined);
    assert.equal(await whoami(), account.other.username);
    assert.equal((await can()).error, undefined);
    assert.equal(site.calls(REFRESH).length, 1);
  });

  test('a refresh asked for during a sign-in is not sent with the new session', async () => {
    await connect();
    await signIn();
    const held = site.next(LOGIN, { hold: true });
    const next = login(account.other);
    await held.seen;
    const refresh = call('refresh');
    await settle();
    held.release();
    assert.equal((await next).error, undefined);
    assert.match((await refresh).error, /session was replaced/);
    assert.equal(site.calls(REFRESH).length, 0);
    assert.equal(await whoami(), account.other.username);
  });

  test('a call of the earlier session is neither renewed nor replayed under the next', async () => {
    await connect();
    await signIn();
    await expireAccess();
    const held = site.next(CHECK, { hold: true });
    const check = can();
    await held.seen;
    await signIn(account.other);
    held.release();
    assert.match((await check).error, /session was replaced/);
    assert.equal(site.calls(CHECK).length, 1);
    assert.equal(site.calls(REFRESH).length, 0);
  });

  test('a check answered 503 is tried again', async () => {
    await connect();
    await signIn();
    site.next(CHECK, { respond: { status: 503 } });
    assert.deepEqual(await can(), { value: true });
    assert.equal(site.calls(CHECK).length, 2);
  });
});

describe('sign-out', () => {
  test('logout ends the session at the server and here', async () => {
    await connect();
    await signIn();
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.equal(site.calls(LOGOUT)[0].status, 204);
    assert.deepEqual(await session(), []);
    assert.match((await can()).error, /logged out/);
    assert.match((await call('refresh')).error, /no access token|logged out/);
    assert.equal(site.calls(CHECK).length + site.calls(REFRESH).length, 0);
  });

  test('logout with the token expired renews once, then signs out', async () => {
    await connect();
    await signIn();
    await expireAccess();
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.equal(site.calls(REFRESH).length, 1);
    assert.deepEqual(site.calls(LOGOUT).map((entry) => entry.status), [401, 204]);
    assert.deepEqual(await session(), []);
  });

  test('a logout that was not accepted is an error, and can be repeated', async () => {
    await connect();
    await signIn();
    site.next(LOGOUT, { respond: { status: 500 } });
    assert.ok((await call('logout')).error);
    assert.ok((await can()).error);
    assert.equal(site.calls(CHECK).length, 0, 'this client makes no more calls');
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(await session(), []);
  });

  test('logout ends the session of a sign-in that was reported as failed', async () => {
    await connect();
    site.next(LOGIN, { replaceBody: '<html>' });
    assert.ok((await login()).error);
    assert.equal((await session()).length, 3, 'the browser holds the session all the same');
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(await session(), []);
  });

  test('logout during a sign-in ends the session that sign-in opens', async () => {
    await connect();
    const held = site.next(LOGIN, { hold: true });
    const late = login();
    await held.seen;
    const logout = call('logout');
    await settle();
    held.release();
    assert.match((await late).error, /nobody was signed in/);
    assert.deepEqual(await logout, { value: undefined });
    assert.deepEqual(await session(), []);
  });

  test('logout takes the result of a refresh on the wire', async () => {
    await connect();
    await signIn();
    const held = site.next(REFRESH, { hold: true });
    const refresh = call('refresh');
    await held.seen;
    const logout = call('logout');
    await settle();
    assert.equal(site.calls(LOGOUT).length, 0);
    held.release();
    assert.ok((await refresh).error);
    assert.deepEqual(await logout, { value: undefined });
    assert.equal(site.calls(REFRESH).length, 1);
    assert.deepEqual(await session(), []);
  });

  test('logout does not end the session of a later sign-in', async () => {
    await connect();
    await signIn();
    const held = site.next(REFRESH, { hold: true });
    const refresh = call('refresh');
    await held.seen;
    const logout = call('logout');
    const next = login(account.other);
    await settle();
    held.release();
    await refresh;
    assert.equal((await next).error, undefined);
    assert.deepEqual(await logout, { value: undefined });
    assert.deepEqual(
      site.log.filter((entry) => !entry.call.includes('/authz/')).map((entry) => `${entry.call.split(' ')[1]} ${entry.status}`),
      [`${LOGIN} 200`, `${REFRESH} 200`, `${LOGOUT} 204`, `${LOGIN} 200`],
    );
    assert.equal(await whoami(), account.other.username);
    assert.equal((await can()).error, undefined);
  });

  test('logout after a page reload', async () => {
    await connect();
    await signIn();
    await load();
    await connect();
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(await session(), []);
  });
});

describe('page reload', () => {
  test('restoreSession takes up the session the browser holds', async () => {
    await connect();
    await signIn();
    await load();
    await connect();
    const { value, error } = await call('restoreSession');
    assert.equal(error, undefined);
    assert.equal(value.username, account.user.username);
    assert.ok(value.userId && value.tenantId && value.orgId);
    assert.deepEqual(await can(), { value: true });
    await expireAccess();
    assert.deepEqual(await can(), { value: true });
    assert.equal(site.calls(REFRESH).length, 1);
  });

  test('restoreSession answers undefined when nobody is signed in', async () => {
    await connect();
    assert.deepEqual(await call('restoreSession'), { value: undefined });
  });

  test('restoreSession reports a server that cannot be asked', async () => {
    await connect();
    site.next(ME, { respond: { status: 503 } });
    assert.ok((await call('restoreSession')).error);
  });

  test('a client built with ids renews an expired session on reload', async () => {
    await connect();
    await signIn();
    const { value } = await call('restoreSession');
    await expireAccess();
    await load();
    await page.evaluate(
      ([base, org, tenant]) => void (window.client = window.sdk.AxiamWasmClient.withIds(base, org, tenant)),
      [site.origin, value.orgId, value.tenantId],
    );
    assert.equal((await call('restoreSession')).value.username, account.user.username);
    assert.equal(site.calls(REFRESH).length, 1);
    assert.deepEqual(await can(), { value: true });
  });
});

describe('a permission denial', () => {
  test('asks nothing, repeats nothing and is no authentication failure', stubOnly, async () => {
    await connect();
    await signIn();
    const body = JSON.stringify({ error: 'authorization_denied', message: 'not permitted' });
    site.next(CHECK, { respond: { status: 403, headers: { 'Content-Type': 'application/json' }, body } });
    assert.match((await can()).error, /^authorization denied/);
    assert.equal(site.calls(CHECK).length, 1);
    assert.equal(site.calls(ME).length, 0);
    assert.equal(site.calls(REFRESH).length, 0);
  });
});

describe('a session that is over', () => {
  for (const [where, base] of [['the same origin', () => site], ['another origin', () => api]]) {
    test(`is no permission denial, on ${where}`, async () => {
      await hideCookies();
      await connect('client', base().origin);
      await signIn();
      await endSession();
      assert.match((await can()).error, /^authentication failed/);
      assert.match((await call('refresh')).error, /^authentication failed/);
      assert.deepEqual(await call('restoreSession'), { value: undefined });
      assert.match((await call('logout')).error, /^authentication failed/);
      assert.equal(base().calls(CHECK).length, 1, 'the check is not repeated');
    });
  }

  test('is asked about once for a check', async () => {
    await connect();
    await signIn();
    await endSession();
    await load();
    await connect();
    assert.match((await can()).error, /^authentication failed/);
    assert.deepEqual(site.log.slice(1).map((entry) => `${entry.call} ${entry.status}`), [`POST ${CHECK} 403`, `GET ${ME} 401`]);
  });

  test('five checks that meet its end share one refresh', async () => {
    await connect();
    await signIn();
    await endSession();
    const answers = await Promise.all(Array.from({ length: 5 }, () => can()));
    for (const { error } of answers) assert.match(error, /^authentication failed/);
    assert.equal(site.calls(REFRESH).length, 1);
  });

  test('because another tab signed out', async () => {
    await connect();
    await signIn();
    const tab = await openTab();
    await inTab(tab, async () => {
      await connect();
      assert.deepEqual(await call('logout'), { value: undefined });
    });
    assert.match((await can()).error, /^authentication failed/);
    assert.deepEqual(await call('restoreSession'), { value: undefined });
  });
});

describe('two tabs', () => {
  test('restoreSession finds the session that the other tab renewed', async () => {
    await connect();
    await signIn();
    const { value } = await call('restoreSession');
    await expireAccess();
    const tabs = [await openTab(), await openTab()];
    for (const tab of tabs) {
      await tab.evaluate(
        ([base, org, tenant]) => void (window.client = window.sdk.AxiamWasmClient.withIds(base, org, tenant)),
        [site.origin, value.orgId, value.tenantId],
      );
    }
    const held = [site.next(REFRESH, { hold: true }), site.next(REFRESH, { hold: true })];
    const restored = tabs.map((tab) => inTab(tab, () => call('restoreSession')));
    await Promise.all(held.map(({ seen }) => seen));
    // The one that renewed is answered first, as at the real server.
    held[0].release();
    await settle();
    held[1].release();
    for (const { value: user } of await Promise.all(restored)) assert.equal(user?.username, account.user.username);
    assert.deepEqual(site.calls(REFRESH).map((entry) => entry.status), [200, 401]);
  });

  test('on another origin, the token of the other tab is taken up, logout included', async () => {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    const tab = await openTab();
    const signInThere = () =>
      inTab(tab, async () => {
        await hideCookies();
        await connect('client', api.origin);
        await signIn();
      });
    await signInThere();
    assert.deepEqual(await can(), { value: true });
    assert.deepEqual(api.calls(CHECK).map((entry) => entry.status), [403, 200]);
    assert.equal(api.calls(ME).length, 1, 'who is signed in is asked once');
    await signInThere();
    assert.deepEqual(await call('refresh'), { value: undefined });
    await signInThere();
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(api.calls(LOGOUT).map((entry) => entry.status), [403, 204]);
    assert.deepEqual(await session(), []);
  });

  test('on another origin, an answer without the token header gives no token', async () => {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    const tab = await openTab();
    await inTab(tab, async () => {
      await hideCookies();
      await connect('client', api.origin);
      await signIn();
    });
    api.next(ME, { dropHeader: 'x-csrf-token' });
    // The call is then treated as after a `401`: it renews, and succeeds.
    assert.deepEqual(await can(), { value: true });
    assert.deepEqual(api.calls(CHECK).map((entry) => entry.status), [403, 200], 'the refused token is not sent again');
  });

  test('on another origin, a request is not repeated for somebody else', async () => {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    const tab = await openTab();
    await inTab(tab, async () => {
      await connect('client', api.origin);
      await signIn(account.other);
    });
    assert.match((await can()).error, /^authentication failed/);
    assert.deepEqual(api.calls(CHECK).map((entry) => entry.status), [403]);
    assert.match((await call('logout')).error, /^authentication failed/);
    assert.equal(await whoami(), account.other.username);
    assert.equal((await call('restoreSession')).value.username, account.other.username);
    assert.equal((await can()).error, undefined);
  });
});

describe('a check that overlaps a change of the cookies', () => {
  /** A check whose preflight is on its way, so that its own cookies are not chosen yet. */
  async function slowCheck() {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    const preflight = api.next(CHECK, { hold: true, preflight: true });
    const check = can();
    await preflight.seen;
    return { check, preflight };
  }

  test('goes before a refresh that is asked for meanwhile', async () => {
    const { check, preflight } = await slowCheck();
    const refresh = call('refresh');
    await settle();
    assert.equal(api.calls(REFRESH).length, 0);
    preflight.release();
    assert.deepEqual(await check, { value: true });
    assert.deepEqual(await refresh, { value: undefined });
    assert.deepEqual(api.calls('/authz/').map((entry) => entry.status), [200]);
  });

  test('is still answered when it hangs and the refresh goes ahead', async () => {
    const { check, preflight } = await slowCheck();
    assert.deepEqual(await call('refresh'), { value: undefined });
    preflight.release();
    assert.deepEqual(await check, { value: true });
    assert.equal(api.calls(REFRESH).length, 1);
  });

  test('is not answered for the next user', async () => {
    const { check, preflight } = await slowCheck();
    await signIn(account.other);
    preflight.release();
    assert.match((await check).error, /session was replaced/);
    assert.ok(api.calls(CHECK).every((entry) => entry.status !== 200));
  });

  test('does not pass on an answer that comes after the session changed', async () => {
    await connect();
    await signIn();
    const held = site.next(CHECK, { hold: true });
    const check = can();
    await held.seen;
    await signIn(account.other);
    held.release();
    assert.match((await check).error, /session was replaced/);
  });

  test('does not hold up a sign-out', async () => {
    await connect();
    await signIn();
    const held = site.next(CHECK, { hold: true });
    const check = can();
    await held.seen;
    const start = Date.now();
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.ok(Date.now() - start < 1500);
    held.release();
    assert.match((await check).error, /session was replaced/);
  });

  test('is not passed by the checks after it while a refresh waits', async () => {
    await connect();
    await signIn();
    const held = site.next(CHECK, { hold: true });
    const slow = can();
    await held.seen;
    const refresh = call('refresh');
    const later = [can(), can()];
    await settle();
    held.release();
    assert.deepEqual(await Promise.all([slow, refresh, ...later]), [{ value: true }, { value: undefined }, { value: true }, { value: true }]);
    assert.deepEqual(site.log.slice(1).map((entry) => entry.call), [`POST ${CHECK}`, `POST ${REFRESH}`, `POST ${CHECK}`, `POST ${CHECK}`]);
  });
});

test('two clients of one page take turns', async () => {
  await connect();
  await connect('second');
  await signIn();
  const held = site.next(REFRESH, { hold: true });
  const refresh = call('refresh');
  await held.seen;
  const next = callOn('second', 'login', account.other.username, account.other.password);
  await settle();
  assert.equal(site.calls(LOGIN).length, 1, 'the sign-in waits for the refresh');
  held.release();
  assert.deepEqual(await refresh, { value: undefined });
  assert.equal((await next).error, undefined);
  assert.equal(await whoami(), account.other.username);
});

describe('another origin of the same site', () => {

  test('sign-in, checks, renewal and sign-out with the CSRF token of the response header', async () => {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    assert.deepEqual(await can(), { value: true });
    await expireAccess();
    assert.deepEqual(await can(), { value: true });
    assert.equal(api.calls(REFRESH).length, 1);
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.ok(api.calls('/authz/').every((entry) => entry.csrfMatches));
    assert.deepEqual(await session(), []);
  });

  test('a refused logout can be repeated', async () => {
    await hideCookies();
    await connect('client', api.origin);
    await signIn();
    api.next(LOGOUT, { respond: { status: 500 } });
    assert.ok((await call('logout')).error);
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(await session(), []);
  });

  test('restoreSession takes up the whole session', async () => {
    await connect('client', api.origin);
    await signIn();
    await load();
    await hideCookies();
    await connect('client', api.origin);
    assert.equal((await call('restoreSession')).value.username, account.user.username);
    assert.deepEqual(await can(), { value: true });
    assert.deepEqual(api.calls('/authz/').map((entry) => entry.status), [200]);
    await expireAccess();
    assert.deepEqual(await can(), { value: true });
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(await session(), []);
  });

  test('logout after a page reload, without restoreSession', async () => {
    await connect('client', api.origin);
    await signIn();
    await load();
    await hideCookies();
    await connect('client', api.origin);
    assert.deepEqual(await call('logout'), { value: undefined });
    assert.deepEqual(api.calls(LOGOUT).map((entry) => entry.status), [403, 204]);
    assert.deepEqual(await session(), []);
  });

  test('a logout after a reload with the access token gone fails, and says so', async () => {
    await connect('client', api.origin);
    await signIn();
    await load();
    await hideCookies();
    await expireAccess();
    await connect('client', api.origin);
    assert.match((await call('logout')).error, /^authentication failed/);
    assert.ok((await session()).includes('axiam_refresh'), 'the session is still there');
  });

  test('an origin that is not on the list gets no session', stubOnly, async () => {
    // `api` serves the page too, and is not on the stub's list.
    await page.goto(api.origin);
    await page.evaluate(async () => {
      window.sdk = await import('/pkg/axiam_sdk_wasm.js');
      await window.sdk.default();
    });
    await connect('client', site.origin);
    assert.ok((await login()).error);
  });
});

test('no request takes the CSRF token, or the question who is signed in, to where a redirect points', stubOnly, async () => {
  const received = [];
  const foreign = createServer((req, res) => {
    received.push(req.method);
    res.writeHead(200, {
      'Access-Control-Allow-Origin': req.headers.origin ?? '*',
      'Access-Control-Allow-Headers': 'content-type, x-csrf-token, x-tenant-id',
      'Access-Control-Allow-Credentials': 'true',
      'Content-Type': 'application/json',
    });
    res.end('{"allowed":true}');
  });
  await new Promise((resolve) => foreign.listen(0, '127.0.0.1', resolve));
  try {
    await connect();
    await signIn();
    const location = `http://127.0.0.1:${foreign.address().port}/`;
    for (const path of [CHECK, REFRESH, LOGOUT]) {
      for (let i = 0; i < 3; i += 1) site.next(path, { respond: { status: 307, headers: { Location: location } } });
    }
    assert.ok((await can()).error);
    assert.ok((await call('refresh')).error);
    assert.ok((await call('logout')).error);
    assert.deepEqual(received, []);
    site.next(ME, { respond: { status: 302, headers: { Location: location } } });
    assert.ok((await call('restoreSession')).error, 'who is signed in is not asked elsewhere');
    assert.deepEqual(received, []);
  } finally {
    foreign.close();
  }
});

test('a closed client makes no more calls', async () => {
  await connect();
  await signIn();
  await call('close');
  assert.match((await can()).error, /closed/);
  assert.match((await call('logout')).error, /closed/);
  assert.equal(site.calls(CHECK).length + site.calls(LOGOUT).length, 0);
});
