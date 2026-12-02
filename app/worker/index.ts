// Cloudflare Worker: serves the wallet, the relayer at /api/relay and the
// device link mailbox at /api/pair. The relayer and the mailbox each live in
// one Durable Object, so the per account lock, the submission queue and the
// mailbox are consistent across the whole deployment, not per instance.
import { DurableObject } from 'cloudflare:workers';
import { CHAINS, netById } from '../src/chains.ts';
import { createRelayer } from '../relayer/handler.ts';
import { createPairing } from '../relayer/pairing.ts';

interface Env {
  RELAY: DurableObjectNamespace<Relay>;
  MAILBOX: DurableObjectNamespace<Mailbox>;
  ASSETS: { fetch(req: Request): Promise<Response> };
  LIMITER: { limit(o: { key: string }): Promise<{ success: boolean }> };
  LIMITER48: { limit(o: { key: string }): Promise<{ success: boolean }> };
  RELAYER_PRIVATE_KEY: string;
  APECHAIN_RPC_URL?: string;
}

const MAX_BODY = 64 * 1024;
const API_HEADERS = {
  'content-type': 'application/json',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};
const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: API_HEADERS });

/** Rate limit key: the full IPv4 address, or the /64 an IPv6 client controls. */
export function client(req: Request) {
  const ip = req.headers.get('cf-connecting-ip');
  if (!ip) return null;
  if (!ip.includes(':')) return ip;
  // Expand "::" to the zero groups it stands for before taking the first four.
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

/** Read at most MAX_BODY bytes; null if the body is larger. */
async function readCapped(req: Request) {
  const reader = req.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) all.set(c, (at += c.byteLength) - c.byteLength);
  return new TextDecoder().decode(all);
}

export class Relay extends DurableObject<Env> {
  // Built on first use, so a missing relayer key never takes the mailbox down.
  #relay?: ReturnType<typeof createRelayer>;
  #net?: number;
  async fetch(req: Request) {
    const url = new URL(req.url);
    let body: unknown = null;
    if (req.method === 'POST') {
      const text = await readCapped(req);
      if (text === null) return reply(413, { error: 'too large' });
      try {
        body = JSON.parse(text);
      } catch {
        return reply(400, { error: 'bad json' });
      }
    }
    // /api/relay is ApeChain, kept for clients from before multi chain.
    const m = /^\/api\/relay(?:\/(\d{1,10}))?$/.exec(url.pathname);
    const net = m && netById(Number(m[1] ?? CHAINS[0].id));
    if (net && req.method === 'POST') {
      if (!body || Array.isArray(body)) return reply(200, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
      // One Durable Object per chain (named by the Worker), so this one only ever serves one chain.
      if (this.#net && this.#net !== net.id) return reply(404, { error: 'not found' });
      this.#net = net.id;
      this.#relay ??= createRelayer(
        this.env,
        {
          get: (k) => this.ctx.storage.get(k),
          put: (k, v) => this.ctx.storage.put(k, v),
        },
        net,
      );
      return reply(200, await this.#relay(body as never, req.headers.get('x-quanta-client') ?? 'unknown'));
    }
    return reply(404, { error: 'not found' });
  }
}

/** The device link mailbox, in its own Durable Object so a flood can not touch the relayer. */
export class Mailbox extends DurableObject<Env> {
  pairing = createPairing(
    {
      get: (k) => this.ctx.storage.get(k),
      put: (k, v) => this.ctx.storage.put(k, v),
      delete: (k) => this.ctx.storage.delete(k),
      list: (prefix, limit, after) => this.ctx.storage.list({ prefix, limit, ...(after ? { startAfter: after } : {}) }),
    },
    async (at) => {
      if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(at);
    },
  );

  async alarm() {
    await this.pairing.sweep();
  }

  async fetch(req: Request) {
    const url = new URL(req.url);
    let body: unknown = null;
    if (req.method === 'POST') {
      const text = await readCapped(req);
      if (text === null) return reply(413, { error: 'too large' });
      try {
        body = JSON.parse(text);
      } catch {
        return reply(400, { error: 'bad json' });
      }
    }
    const r = await this.pairing.pair(req.method, url.pathname, body, req.headers.get('x-quanta-client') ?? 'unknown');
    return reply(r.status, r.body);
  }
}

export default {
  async fetch(req: Request, env: Env) {
    const url = new URL(req.url);
    // Never serve the wallet, or answer the API, over plain HTTP.
    if (url.protocol === 'http:') {
      url.protocol = 'https:';
      return Response.redirect(url.toString(), 301);
    }
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);

    // Turn away what can not be the wallet before it counts against the
    // caller's rate limit, so another website open in the same browser can
    // not use it up: only GET and JSON POST, and nothing a page loads as an
    // image, frame, script or form.
    if (req.method !== 'GET' && req.method !== 'POST') return reply(405, { error: 'method not allowed' });
    // The wallet always sends this header; a cross site page can only add it
    // through a CORS preflight, which is refused above (OPTIONS is not allowed).
    if (req.headers.get('x-quanta') !== '1') return reply(403, { error: 'forbidden' });
    if (req.method === 'POST') {
      // A JSON content type forces a CORS preflight, which this API never
      // answers, so other websites can not drive it from visitors' browsers.
      if (!req.headers.get('content-type')?.toLowerCase().startsWith('application/json')) {
        return reply(415, { error: 'content type must be application/json' });
      }
      const len = Number(req.headers.get('content-length') ?? NaN);
      if (Number.isFinite(len) && len > MAX_BODY) return reply(413, { error: 'too large' });
    }

    const who = client(req);
    if (!who) return reply(400, { error: 'no client address' });
    if (!(await env.LIMITER.limit({ key: who })).success) return reply(429, { error: 'rate limited' });
    // A whole IPv6 /48 is cheap to get, so it shares one larger budget at the edge too.
    const net = who.endsWith('::/64') ? who.split(':').slice(0, 3).join(':') : null;
    if (net && !(await env.LIMITER48.limit({ key: net })).success) return reply(429, { error: 'rate limited' });
    const headers = new Headers(req.headers);
    headers.set('x-quanta-client', who);
    const forwarded = new Request(req, { headers });
    if (url.pathname === '/api/pair' || url.pathname.startsWith('/api/pair/')) {
      return env.MAILBOX.get(env.MAILBOX.idFromName('main')).fetch(forwarded);
    }
    // ApeChain keeps its original object ('main') and with it its state; every other chain gets its own.
    const route = /^\/api\/relay\/(\d{1,10})$/.exec(url.pathname);
    const chain = route ? netById(Number(route[1])) : CHAINS[0];
    if (!chain) return reply(404, { error: 'not found' });
    return env.RELAY.get(env.RELAY.idFromName(chain.id === CHAINS[0].id ? 'main' : `chain:${chain.id}`)).fetch(forwarded);
  },
};
