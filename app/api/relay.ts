// Vercel function wrapper around the relayer. Set RELAYER_PRIVATE_KEY in the
// project environment; the key only needs enough APE to front gas.
import { createRelayer } from '../relayer/handler.ts';

let handle: ReturnType<typeof createRelayer> | undefined;

export async function POST(request: Request) {
  handle ??= createRelayer(process.env);
  const body = await request.json().catch(() => null);
  if (!body || Array.isArray(body)) {
    return Response.json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
  }
  return Response.json(await handle(body));
}
