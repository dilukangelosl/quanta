import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { createRelayer } from './relayer/handler.ts';
import { createPairing } from './relayer/pairing.ts';

// Serves the relayer and link mailbox at /api during `npm run dev`, the same
// paths the Cloudflare Worker serves in production.
function relayer(env: Record<string, string>): Plugin {
  return {
    name: 'quanta-relayer',
    apply: 'serve',
    configureServer(server) {
      if (!env.RELAYER_PRIVATE_KEY) {
        server.config.logger.warn('RELAYER_PRIVATE_KEY not set, /api/relay is disabled');
        return;
      }
      const handle = createRelayer(env);
      const mem = new Map<string, unknown>();
      const { pair } = createPairing(
        {
          get: async (k) => mem.get(k) as never,
          put: async (k, v) => void mem.set(k, v),
          delete: async (k) => mem.delete(k),
          list: async (prefix, limit, after) =>
            new Map([...mem].filter(([k]) => k.startsWith(prefix) && (!after || k > after)).sort().slice(0, limit)) as never,
        },
      );
      const readBody = async (req: import('node:http').IncomingMessage) => {
        let body = '';
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 64 * 1024) return null;
        }
        return body;
      };
      server.middlewares.use('/api/pair', async (req, res) => {
        // Same gate as production: a JSON content type forces a CORS preflight,
        // so other websites can not drive a local relayer holding a real key.
        if (req.method === 'POST' && !String(req.headers['content-type'] ?? '').startsWith('application/json')) {
          res.statusCode = 415;
          return void res.end();
        }
        const text = await readBody(req);
        let body: unknown = null;
        try {
          body = text ? JSON.parse(text) : null;
        } catch {
          body = null; // invalid JSON is rejected by the mailbox as a bad request
        }
        const r = text === null ? { status: 413, body: { error: 'too large' } } : await pair(req.method ?? 'GET', '/api/pair' + (req.url === '/' ? '' : req.url), body);
        res.statusCode = r.status;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(r.body));
      });
      server.middlewares.use('/api/relay', async (req, res) => {
        // Same gate as production: a JSON content type forces a CORS preflight,
        // so other websites can not drive a local relayer holding a real key.
        if (req.method === 'POST' && !String(req.headers['content-type'] ?? '').startsWith('application/json')) {
          res.statusCode = 415;
          return void res.end();
        }
        let body = '';
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 64 * 1024) return void ((res.statusCode = 413), res.end());
        }
        let out;
        try {
          out = await handle(JSON.parse(body), req.socket.remoteAddress);
        } catch {
          out = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } };
        }
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(out));
      });
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  return {
    plugins: [react(), relayer(env)],
    server: { fs: { allow: ['..'] } },
  };
});
