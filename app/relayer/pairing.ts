// Device link mailbox. Holds only public data for 15 minutes: the new
// device's public key, then up to four account offers from approving devices.
// Nothing here is trusted: the new device keeps only an offer that matches
// the confirm code the user types (see src/pairing.ts).
import { commitment, type DeviceKey } from '../src/pairing.ts';

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<unknown>;
  list<T>(prefix: string): Promise<Map<string, T>>;
}

const TTL_MS = 15 * 60_000;
const MAX_ENTRIES = 5_000;
const MAX_OFFERS = 4;
const hex32 = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v);
const isKey = (k: unknown): k is DeviceKey => {
  const o = k as DeviceKey;
  return !!o && hex32(o.root) && hex32(o.pkSeed) && Number.isInteger(o.height) && o.height >= 1 && o.height <= 20;
};
const cleanKey = (k: DeviceKey): DeviceKey => ({ root: k.root, pkSeed: k.pkSeed, height: k.height });

type Offer = { address: string; slot: number; recovery: DeviceKey };
type Entry = { key: DeviceKey; at: number; offers: Offer[] };

/** `schedule` asks the host to call `sweep` later (a Durable Object alarm). */
export function createPairing(store: Store, chainId: number, schedule: (at: number) => Promise<void> = async () => {}) {
  const json = (status: number, body: unknown) => ({ status, body });
  const expired = (e: Entry) => Date.now() - e.at > TTL_MS;

  async function count() {
    return (await store.get<number>('meta:count')) ?? 0;
  }

  async function sweep() {
    const all = await store.list<Entry>('pair:');
    let live = 0;
    for (const [k, e] of all) {
      if (expired(e)) await store.delete(k);
      else live++;
    }
    await store.put('meta:count', live);
    if (live) await schedule(Date.now() + TTL_MS);
  }

  async function pair(method: string, path: string, body: unknown) {
    const code = path.split('/')[3] ?? '';
    if (method === 'POST' && !code) {
      if (!isKey(body)) return json(400, { error: 'bad key' });
      const key = cleanKey(body);
      const c = commitment(chainId, key);
      const existing = await store.get<Entry>(`pair:${c}`);
      if (!existing || expired(existing)) {
        const n = await count();
        if (n >= MAX_ENTRIES) return json(503, { error: 'busy, try again in a few minutes' });
        await store.put(`pair:${c}`, { key, at: Date.now(), offers: [] } satisfies Entry);
        await store.put('meta:count', n + (existing ? 0 : 1));
        if (n === 0) await schedule(Date.now() + TTL_MS);
      }
      return json(200, { code: c });
    }
    if (!/^[0-9A-Z]{12}$/.test(code)) return json(404, { error: 'not found' });
    const e = await store.get<Entry>(`pair:${code}`);
    if (!e || expired(e)) return json(404, { error: 'not found' });
    if (method === 'GET') return json(200, { key: e.key, offers: e.offers });
    if (method === 'POST') {
      const o = body as Partial<Offer>;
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
      const offer: Offer = { address: o.address, slot: o.slot as number, recovery: cleanKey(o.recovery) };
      if (!e.offers.some((x) => JSON.stringify(x) === JSON.stringify(offer))) {
        if (e.offers.length >= MAX_OFFERS) return json(409, { error: 'too many offers for this code' });
        e.offers.push(offer);
        await store.put(`pair:${code}`, e);
      }
      return json(200, { ok: true });
    }
    return json(405, { error: 'method not allowed' });
  }

  return { pair, sweep };
}
