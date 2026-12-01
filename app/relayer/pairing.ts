// Device link mailbox. Holds only public data for 15 minutes: the new
// device's public key, then the account offer from the approving device.
// The codes in src/pairing.ts make tampering here detectable by the devices.
import { linkCode, type DeviceKey } from '../src/pairing.ts';

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<unknown>;
}

const TTL_MS = 15 * 60_000;
const hex32 = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v);
const isKey = (k: unknown): k is DeviceKey => {
  const o = k as DeviceKey;
  return !!o && hex32(o.root) && hex32(o.pkSeed) && Number.isInteger(o.height) && o.height >= 1 && o.height <= 20;
};

type Entry = { key: DeviceKey; at: number; link?: unknown };

export function createPairing(store: Store, chainId: number) {
  const json = (status: number, body: unknown) => ({ status, body });

  async function entry(code: string) {
    const e = await store.get<Entry>(`pair:${code}`);
    if (e && Date.now() - e.at > TTL_MS) {
      await store.delete(`pair:${code}`);
      return undefined;
    }
    return e;
  }

  return async function pair(method: string, path: string, body: unknown) {
    const code = path.split('/')[3] ?? '';
    if (method === 'POST' && !code) {
      if (!isKey(body)) return json(400, { error: 'bad key' });
      const key = { root: body.root, pkSeed: body.pkSeed, height: body.height };
      const c = linkCode(chainId, key);
      if (!(await entry(c))) await store.put(`pair:${c}`, { key, at: Date.now() });
      return json(200, { code: c });
    }
    if (!/^[0-9A-Z]{12}$/.test(code)) return json(404, { error: 'not found' });
    const e = await entry(code);
    if (!e) return json(404, { error: 'not found' });
    if (method === 'GET') return json(200, { key: e.key, link: e.link });
    if (method === 'POST') {
      const o = body as { address?: unknown; slot?: unknown; recovery?: unknown };
      if (
        typeof o?.address !== 'string' ||
        !/^0x[0-9a-fA-F]{40}$/.test(o.address) ||
        !Number.isInteger(o.slot) ||
        (o.slot as number) < 1 ||
        (o.slot as number) > 15 ||
        !isKey(o.recovery)
      ) {
        return json(400, { error: 'bad offer' });
      }
      const r = o.recovery as DeviceKey;
      await store.put(`pair:${code}`, {
        ...e,
        link: { address: o.address, slot: o.slot, recovery: { root: r.root, pkSeed: r.pkSeed, height: r.height } },
      });
      return json(200, { ok: true });
    }
    return json(405, { error: 'method not allowed' });
  };
}
