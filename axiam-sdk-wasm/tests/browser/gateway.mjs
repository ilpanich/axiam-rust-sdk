/**
 * What stands between the browser and the server in these tests: it serves the page and the built
 * package, forwards everything else, notes every API request, and can hold or replace an answer.
 * The server behind it can therefore be the stub or a real AXIAM.
 */
import { createServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { readFile } from 'node:fs/promises';
import { join, basename } from 'node:path';

const TYPES = { '.js': 'text/javascript', '.wasm': 'application/wasm' };

function forward(upstream, req, body) {
  // The path alone comes from the request: whatever it says, it goes to the upstream.
  const target = new URL(upstream);
  const send = target.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const out = send(target, { path: req.url, method: req.method, headers: { ...req.headers, host: target.host } }, async (res) => {
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      const headers = { ...res.headers };
      for (const hop of ['transfer-encoding', 'connection', 'keep-alive', 'content-length']) delete headers[hop];
      resolve({ status: res.statusCode, headers, body: Buffer.concat(chunks) });
    });
    out.on('error', reject);
    out.end(body);
  });
}

export async function startGateway({ upstream, pkgDir, port = 0 }) {
  /** Every API request but a preflight, in the order of arrival. */
  const log = [];
  const planned = [];

  const server = createServer(async (req, res) => {
    const path = req.url.split('?')[0];
    if (path === '/' || path === '/favicon.ico') {
      res.writeHead(200, { 'Content-Type': 'text/html' }).end('<!doctype html><title>test</title>');
      return;
    }
    if (path.startsWith('/pkg/')) {
      const name = basename(path);
      const file = await readFile(join(pkgDir, name));
      res.writeHead(200, { 'Content-Type': TYPES[name.slice(name.lastIndexOf('.'))] ?? 'text/plain' }).end(file);
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const cookies = req.headers.cookie ?? '';
    const cookie = (name) => new RegExp(`(?:^|; )${name}=([^;]*)`).exec(cookies)?.[1];
    const preflight = req.method === 'OPTIONS';
    const entry = {
      call: `${req.method} ${path}`,
      csrfSent: req.headers['x-csrf-token'] !== undefined,
      csrfMatches: req.headers['x-csrf-token'] !== undefined && req.headers['x-csrf-token'] === cookie('axiam_csrf'),
      withAccess: cookie('axiam_access') !== undefined,
      withRefresh: cookie('axiam_refresh') !== undefined,
    };
    if (!preflight) log.push(entry);
    const at = planned.findIndex((plan) => plan.preflight === preflight && entry.call.endsWith(plan.path));
    const plan = at < 0 ? undefined : planned.splice(at, 1)[0];
    let answer = plan?.respond
      ? { headers: {}, body: '', ...plan.respond }
      : await forward(upstream, req, Buffer.concat(chunks)).catch(() => ({ status: 502, headers: {}, body: '' }));
    if (plan?.replaceBody !== undefined) answer = { ...answer, body: plan.replaceBody };
    if (plan?.dropHeader !== undefined) delete answer.headers[plan.dropHeader];
    if (plan) {
      plan.arrived();
      await plan.held;
    }
    entry.status = answer.status;
    res.writeHead(answer.status, answer.headers);
    res.end(answer.body);
  });
  await new Promise((resolve) => server.listen(port, 'localhost', resolve));

  return {
    origin: `http://localhost:${server.address().port}`,
    log,
    /** The calls whose path contains `part`. */
    calls: (part) => log.filter((entry) => entry.call.includes(part)),
    /**
     * Act on the next request to `path`: `respond` answers in the server's place, `replaceBody`
     * changes the body of its answer, `dropHeader` takes a header off it, `hold` keeps the answer back until `release()`. With
     * `preflight`, the next preflight instead.
     */
    next(path, { hold = false, preflight = false, ...how } = {}) {
      let arrived;
      let release;
      const seen = new Promise((resolve) => (arrived = resolve));
      const held = new Promise((resolve) => (release = resolve));
      if (!hold) release();
      planned.push({ path, preflight, arrived, held, ...how });
      return { seen, release };
    },
    reset() {
      log.length = 0;
      planned.length = 0;
    },
    close: () => {
      server.closeAllConnections();
      server.close();
    },
  };
}
