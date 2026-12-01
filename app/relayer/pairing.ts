// Device link mailbox. Holds only public data for 15 minutes: the new
// device's public key, then up to four account offers from approving devices.
// Nothing here is trusted: the new device keeps only an offer that matches
// the confirm code the user types (see src/pairing.ts).
import { isCommitment, type DeviceKey } from '../src/pairing.ts';

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<unknown>;
  list<T>(prefix: string): Promise<Map<string, T>>;
}

const TTL_MS = 15 * 60_000;
const MAX_ENTRIES = 5_000;
const MAX_OFFERS = 4;
/** Live mailbox entries one client (IPv4 address or IPv6 /64) may hold. */
const MAX_PER_CLIENT = 3;
const hex32 = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v);
const isKey = (k: unknown): k is DeviceKey => {
  const o = k as DeviceKey;
  return !!o && hex32(o.root) && hex32(o.pkSeed) && Number.isInteger(o.height) && o.height >= 1 && o.height <= 20;
};
const cleanKey = (k: DeviceKey): DeviceKey => ({ root: k.root, pkSeed: k.pkSeed, height: k.height });

type Offer = { address: string; slot: number; recovery: DeviceKey };
type Entry = { key: DeviceKey; at: number; offers: Offer[]; client: string };

/** `schedule` asks the host to call `sweep` later (a Durable Object alarm). */
export function createPairing(store: Store, schedule: (at: number) => Promise<void> = async () => {}) {
  const json = (status: number, body: unknown) => ({ status, body });
  const expired = (e: Entry) => Date.now() - e.at > TTL_MS;

  async function count() {
    return (await store.get<number>('meta:count')) ?? 0;
  }

  async function sweep() {
    const all = await store.list<Entry>('pair:');
    let live = 0;
    const perClient = new Map<string, number>();
    for (const [k, e] of all) {
      if (expired(e)) {
        await store.delete(k);
      } else {
        live++;
        perClient.set(e.client, (perClient.get(e.client) ?? 0) + 1);
      }
    }
    await store.put('meta:count', live);
    for (const [k] of await store.list<number>('client:')) {
      const n = perClient.get(k.slice('client:'.length)) ?? 0;
      if (n) await store.put(k, n);
      else await store.delete(k);
    }
    if (live) await schedule(Date.now() + TTL_MS);
  }

  /** `client` is the caller's rate limit identity, set by the Worker. */
  async function pair(method: string, path: string, body: unknown, client = 'local') {
    const code = path.split('/')[3] ?? '';
    if (method === 'POST' && !code) {
      // The commitment is keyed with a secret only the devices know, so the
      // server can not check it; the approving device does.
      const b = body as { code?: unknown; key?: unknown };
      if (typeof b?.code !== 'string' || !isCommitment(b.code) || !isKey(b.key)) return json(400, { error: 'bad request' });
      const key = cleanKey(b.key);
      const existing = await store.get<Entry>(`pair:${b.code}`);
      if (existing && !expired(existing)) {
        return JSON.stringify(existing.key) === JSON.stringify(key) ? json(200, { code: b.code }) : json(409, { error: 'code taken' });
      }
      const n = await count();
      if (n >= MAX_ENTRIES) return json(503, { error: 'busy, try again in a few minutes' });
      const mine = (await store.get<number>(`client:${client}`)) ?? 0;
      if (mine >= MAX_PER_CLIENT) return json(429, { error: 'too many pending links, wait a few minutes' });
      await store.put(`pair:${b.code}`, { key, at: Date.now(), offers: [], client } satisfies Entry);
      await store.put(`client:${client}`, mine + 1);
      await store.put('meta:count', n + (existing ? 0 : 1));
      if (n === 0) await schedule(Date.now() + TTL_MS);
      return json(200, { code: b.code });
    }
    if (!isCommitment(code)) return json(404, { error: 'not found' });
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
