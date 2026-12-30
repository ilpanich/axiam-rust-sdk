/**
 * A small AXIAM for the browser tests: only the session routes, but with what a browser session
 * depends on done as the server does it. Mirrors `crates/axiam-api-rest` (`handlers/auth.rs`,
 * `middleware/csrf.rs`) of the server repository:
 *
 * - `axiam_access` and `axiam_refresh` are `HttpOnly`, all three cookies `Secure; SameSite=Strict`,
 *   the refresh cookie scoped to its own path;
 * - `X-CSRF-Token` is a response header of a sign-in, of a refresh and of `GET /auth/me` (there the
 *   caller's own cookie, never a new value), and of nothing else;
 * - a state-changing request must echo the `axiam_csrf` cookie, checked before the session is;
 * - an access token that is missing, expired or from before a refresh is a `401`; a refresh token
 *   works once;
 * - across origins, the listed ones alone get credentials, the four request headers beside
 *   `Accept`, and sight of `X-CSRF-Token` and `Retry-After`; a preflight of another is refused.
 */
import { createServer } from 'node:http';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { totp } from './totp.mjs';

const ACCESS_SECONDS = 900;
const SESSION_SECONDS = 86_400;
const REFRESH_PATH = '/api/v1/auth/refresh';

const CSRF_EXEMPT = new Set([
  '/api/v1/auth/login',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/opaque/register/start',
  '/api/v1/auth/opaque/login/start',
  '/api/v1/auth/opaque/login/finish',
]);

const secret = () => randomBytes(24).toString('hex');

function cookiesOf(req) {
  const pairs = (req.headers.cookie ?? '').split(';').map((pair) => pair.trim().split('='));
  return Object.fromEntries(pairs.filter(([name]) => name));
}

/**
 * Start the stub.
 *
 * @param {object} options
 * @param {string[]} options.allowedOrigins The CORS list.
 * @param {object} options.opaque The server half of OPAQUE (`tests/opaque-server`).
 */
export async function startStub({ allowedOrigins, opaque }) {
  const org = { id: randomUUID(), slug: 'acme' };
  const tenant = { id: randomUUID(), slug: 'default' };
  const users = ['alice', 'bob', 'carol'].map((username) => ({
    id: randomUUID(),
    username,
    password: secret(),
  }));
  const [alice, bob, carol] = users;
  carol.totpSecret = Array.from({ length: 32 }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[randomInt(32)]).join('');
  const resource = randomUUID();

  const access = new Map(); // access token -> { user, session, expires }
  const refresh = new Map(); // refresh token -> { user, session }
  const challenges = new Map(); // challenge token -> user
  const opaqueSessions = new Map(); // opaque_session -> what it stands for

  const describe = (user) => ({
    id: user.id,
    username: user.username,
    email: `${user.username}@example.test`,
    tenant_id: tenant.id,
    tenant_slug: tenant.slug,
    org_slug: org.slug,
    organization_level: false,
    principal_tenant_id: tenant.id,
    principal_tenant_slug: tenant.slug,
    org_id: org.id,
  });

  /** The three cookies and the header of `cookie_response_from_output`. */
  function openSession(user, session) {
    const tokens = { access: secret(), refresh: secret(), csrf: secret() };
    access.set(tokens.access, { user, session, expires: Date.now() + ACCESS_SECONDS * 1000 });
    refresh.set(tokens.refresh, { user, session });
    return {
      'Set-Cookie': [
        `axiam_access=${tokens.access}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=${ACCESS_SECONDS}`,
        `axiam_refresh=${tokens.refresh}; HttpOnly; SameSite=Strict; Secure; Path=${REFRESH_PATH}; Max-Age=${SESSION_SECONDS}`,
        `axiam_csrf=${tokens.csrf}; SameSite=Strict; Secure; Path=/; Max-Age=${SESSION_SECONDS}`,
      ],
      'X-CSRF-Token': tokens.csrf,
    };
  }

  function endAccess(session) {
    for (const [token, held] of access) if (held.session === session) access.delete(token);
  }

  function signedIn(user) {
    const session = randomUUID();
    return [200, { user: describe(user), session_id: session, expires_in: ACCESS_SECONDS }, openSession(user, session)];
  }

  const refused = (status, error, message) => [status, { error, message }];
  const unauthorized = (message) => refused(401, 'authentication_failed', message);

  const routes = new Map(Object.entries({
    'POST /api/v1/auth/login': (body) => {
      const named = body.org_slug === org.slug || body.org_id === org.id;
      const inTenant = body.tenant_slug === tenant.slug || body.tenant_id === tenant.id;
      const user = users.find((u) => u.username === body.username_or_email && u.password === body.password);
      if (!named || !inTenant || !user) return unauthorized('invalid credentials');
      if (!user.totpSecret) return signedIn(user);
      const challenge = secret();
      challenges.set(challenge, user);
      return [202, { mfa_required: true, challenge_token: challenge, available_methods: ['totp'] }];
    },
    'POST /api/v1/auth/mfa/verify': (body) => {
      const user = challenges.get(body.challenge_token);
      if (!user || body.totp_code !== totp(user.totpSecret)) return unauthorized('invalid code');
      challenges.delete(body.challenge_token);
      return signedIn(user);
    },
    'POST /api/v1/auth/opaque/register/start': (body) => {
      const [setup, response] = opaque.registrationStart(body.registration_request);
      const id = secret();
      opaqueSessions.set(id, { setup });
      return [200, { opaque_session: id, registration_response: response, ksf: 'argon2id', memory_kib: 8192, iterations: 1, parallelism: 1 }];
    },
    'POST /api/v1/auth/opaque/login/start': (body) => {
      const user = users.find((u) => u.username === body.username_or_email);
      if (!user?.opaque) return refused(404, 'not_found', 'not found');
      const id = secret();
      opaqueSessions.set(id, { user });
      const { setup, record } = user.opaque;
      return [200, { opaque_session: id, ke2: opaque.loginStart(setup, record, body.ke1), mode: 'required', ksf: 'argon2id', memory_kib: 8192, iterations: 1, parallelism: 1 }];
    },
    'POST /api/v1/auth/opaque/login/finish': (body) => {
      const { user } = opaqueSessions.get(body.opaque_session) ?? {};
      // `KE3` is not checked: these tests are about the session, not the protocol.
      return user && body.ke3 ? signedIn(user) : unauthorized('invalid credentials');
    },
    [`POST ${REFRESH_PATH}`]: (body, { cookies }) => {
      const held = refresh.get(cookies.axiam_refresh);
      if (!held || body.tenant_id !== tenant.id) return unauthorized('invalid refresh token');
      refresh.delete(cookies.axiam_refresh);
      endAccess(held.session);
      return [200, { expires_in: ACCESS_SECONDS }, openSession(held.user, held.session)];
    },
    'POST /api/v1/auth/logout': (_body, { session }) => {
      endAccess(session);
      for (const [token, held] of refresh) if (held.session === session) refresh.delete(token);
      const gone = 'SameSite=Strict; Secure; Max-Age=0';
      return [204, undefined, {
        'Set-Cookie': [
          `axiam_access=; HttpOnly; Path=/; ${gone}`,
          `axiam_refresh=; HttpOnly; Path=${REFRESH_PATH}; ${gone}`,
          `axiam_csrf=; Path=/; ${gone}`,
        ],
      }];
    },
    'GET /api/v1/auth/me': (_body, { user, cookies }) => [
      200,
      { user: describe(user), permissions: ['documents:read'] },
      cookies.axiam_csrf && { 'X-CSRF-Token': cookies.axiam_csrf },
    ],
    'POST /api/v1/authz/check': (body) => [200, { allowed: body.resource_id === resource }],
    'POST /api/v1/authz/check/batch': (body) => [200, { results: body.checks.map((c) => ({ allowed: c.resource_id === resource })) }],
  }));
  const needsSession = (route) => /auth\/(logout|me)$|authz\//.test(route);

  function answer(req, body) {
    const path = req.url.split('?')[0];
    const route = `${req.method} ${path}`;
    const handler = routes.get(route);
    if (typeof handler !== 'function') return refused(404, 'not_found', 'not found');
    const cookies = cookiesOf(req);
    const csrf = req.headers['x-csrf-token'];
    if (req.method !== 'GET' && !CSRF_EXEMPT.has(path) && (!csrf || csrf !== cookies.axiam_csrf)) {
      return refused(403, 'authorization_denied', 'CSRF validation failed');
    }
    const held = access.get(cookies.axiam_access);
    if (needsSession(route) && !(held && held.expires > Date.now())) return unauthorized('invalid token');
    return handler(body, { cookies, ...held });
  }

  function corsHeaders(origin) {
    if (!allowedOrigins.includes(origin)) return {};
    return {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Expose-Headers': 'X-CSRF-Token, Retry-After',
      Vary: 'Origin',
    };
  }

  const server = createServer(async (req, res) => {
    const cors = corsHeaders(req.headers.origin);
    if (req.method === 'OPTIONS' && !allowedOrigins.includes(req.headers.origin)) {
      res.writeHead(400).end();
      return;
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(200, {
        ...cors,
        'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'authorization, content-type, accept, x-csrf-token, x-tenant-id, x-axiam-tenant',
      });
      res.end();
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const text = Buffer.concat(chunks).toString();
    const [status, body, headers] = answer(req, text ? JSON.parse(text) : {});
    res.writeHead(status, { ...cors, ...headers, ...(body && { 'Content-Type': 'application/json' }) });
    res.end(body && JSON.stringify(body));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  return {
    url: `http://127.0.0.1:${server.address().port}`,
    account: { org: org.slug, tenant: tenant.slug, resource, user: alice, other: bob, mfa: carol },
    /** Store what `opaqueEnrollment` made, as a password change would. */
    enrol(user, enrollment) {
      const { setup } = opaqueSessions.get(enrollment.opaqueSession);
      user.opaque = { setup, record: enrollment.registrationRecord };
    },
    close: () => server.close(),
  };
}
