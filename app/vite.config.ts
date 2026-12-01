import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { createRelayer } from './relayer/handler.ts';

// Serves the relayer at /api/relay during `npm run dev`, the same path the
// Vercel function uses in production.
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
      server.middlewares.use('/api/relay', async (req, res) => {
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
