// Cloudflare Worker: serves the wallet, the relayer at /api/relay and the
// device link mailbox at /api/pair. All API state lives in one Durable
// Object, so the in flight lock, the submission queue and the mailbox are
// consistent across the whole deployment, not per instance.
import { DurableObject } from 'cloudflare:workers';
import { createRelayer } from '../relayer/handler.ts';
import { createPairing } from '../relayer/pairing.ts';

interface Env {
  RELAY: DurableObjectNamespace<Relay>;
  ASSETS: { fetch(req: Request): Promise<Response> };
  LIMITER?: { limit(o: { key: string }): Promise<{ success: boolean }> };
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

export class Relay extends DurableObject<Env> {
  relay = createRelayer(this.env);
  pair = createPairing(
    {
      get: (k) => this.ctx.storage.get(k),
      put: (k, v) => this.ctx.storage.put(k, v),
      delete: (k) => this.ctx.storage.delete(k),
    },
    33139,
  );

  async fetch(req: Request) {
    const url = new URL(req.url);
    const text = req.method === 'POST' ? await req.text() : '';
    if (text.length > MAX_BODY) return reply(413, { error: 'too large' });
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      return reply(400, { error: 'bad json' });
    }
    if (url.pathname === '/api/relay' && req.method === 'POST') {
      if (!body || Array.isArray(body)) return reply(200, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
      return reply(200, await this.relay(body as never, req.headers.get('cf-connecting-ip') ?? 'unknown'));
    }
    if (url.pathname === '/api/pair' || url.pathname.startsWith('/api/pair/')) {
      const r = await this.pair(req.method, url.pathname, body);
      return reply(r.status, r.body);
    }
    return reply(404, { error: 'not found' });
  }
}

export default {
  async fetch(req: Request, env: Env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
    if (env.LIMITER && !(await env.LIMITER.limit({ key: ip })).success) return reply(429, { error: 'rate limited' });
    return env.RELAY.get(env.RELAY.idFromName('main')).fetch(req);
  },
};
