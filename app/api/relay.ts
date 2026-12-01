// Vercel function wrapper around the relayer. Set RELAYER_PRIVATE_KEY in the
// project environment; the key only needs enough APE to front gas.
import { createRelayer } from '../relayer/handler.ts';

let handle: ReturnType<typeof createRelayer> | undefined;

const MAX_BODY = 64 * 1024;
const invalid = { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } };

export async function POST(request: Request) {
  handle ??= createRelayer(process.env);
  const text = await request.text().catch(() => '');
  if (text.length > MAX_BODY) return Response.json(invalid, { status: 413 });
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return Response.json(invalid);
  }
  if (!body || Array.isArray(body)) return Response.json(invalid);
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0].trim() || 'unknown';
  return Response.json(await handle(body, ip));
}
