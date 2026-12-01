// Device link mailbox. Holds only public data for 15 minutes: the new
// device's public key, then up to four account offers from approving devices.
// Nothing here is trusted: the new device keeps only an offer that matches
// the confirm code the user types (see src/pairing.ts).
import { isMailboxId, type DeviceKey } from '../src/pairing.ts';

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<unknown>;
  /** One page of keys with this prefix, in key order, starting after `after`. */
  list<T>(prefix: string, limit: number, after?: string): Promise<Map<string, T>>;
}

const PAGE = 256;

const TTL_MS = 15 * 60_000;
// Entries stay as tombstones this long after they expire, so a mailbox id can
// never be claimed a second time by someone who saw the code.
const KEEP_MS = 24 * 60 * 60_000;
const MAX_ENTRIES = 5_000;
const MAX_OFFERS = 4;
/** Live mailbox entries one client (IPv4 address or IPv6 /64) may hold, and one IPv6 /48. */
const MAX_PER_CLIENT = 5;
const MAX_PER_48 = 20;
const hex = (v: unknown, bytes: number): v is string => typeof v === 'string' && new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(v);
/** The IPv6 /48 a client key ("a:b:c:d::/64") belongs to, or null for IPv4. */
const net48 = (client: string) => (client.endsWith('::/64') ? client.split(':').slice(0, 3).join(':') : null);
const hex32 = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v);
const isKey = (k: unknown): k is DeviceKey => {
  const o = k as DeviceKey;
  return !!o && hex32(o.root) && hex32(o.pkSeed) && Number.isInteger(o.height) && o.height >= 1 && o.height <= 20;
};
// Lowercased, so copies that differ only in letter case collapse into one.
const cleanKey = (k: DeviceKey): DeviceKey => ({ root: k.root.toLowerCase() as DeviceKey['root'], pkSeed: k.pkSeed.toLowerCase() as DeviceKey['pkSeed'], height: k.height });

type Offer = { address: string; slot: number; recovery: DeviceKey; nonce: string };
type Entry = { key: DeviceKey; mac: string; at: number; offers: Offer[]; client: string };

/** `schedule` asks the host to call `sweep` later (a Durable Object alarm). */
export function createPairing(store: Store, schedule: (at: number) => Promise<void> = async () => {}) {
  const json = (status: number, body: unknown) => ({ status, body });
  const expired = (e: Entry) => Date.now() - e.at > TTL_MS;
  // A client's quota is the list of its mailbox ids that are still live, so a
  // link counts for exactly as long as it lives (offers extend it), and stops
  // the moment it expires rather than at the next sweep.
  const fresh = async (ids: unknown) => {
    const out: string[] = [];
    for (const id of Array.isArray(ids) ? ids : []) {
      if (typeof id !== 'string') continue;
      const e = await store.get<Entry>(`pair:${id}`);
      if (e && !expired(e)) out.push(id);
      else if (e) {
        // Expired: retire it now so the global count drops with the quota,
        // not only at the next sweep (which rebuilds the exact count anyway).
        await store.put(`used:${id}`, e.at);
        await store.delete(`pair:${id}`);
        await store.put('meta:count', Math.max(0, (await count()) - 1));
      }
    }
    return out;
  };

  async function count() {
    return (await store.get<number>('meta:count')) ?? 0;
  }

  /** Iterate every key with a prefix, one bounded page at a time. */
  async function* each<T>(prefix: string) {
    let after: string | undefined;
    for (;;) {
      const page = await store.list<T>(prefix, PAGE, after);
      for (const entry of page) yield entry;
      if (page.size < PAGE) return;
      after = [...page.keys()].pop();
    }
  }

  /**
   * Expired links become small tombstones (`used:<id>` = time), so an id can
   * never be claimed twice; tombstones go after a day. Counts are rebuilt from
   * live links only. Always reschedules, so a failed run never leaves the
   * counters stuck.
   */
  async function sweep() {
    try {
      let live = 0;
      const perClient = new Map<string, string[]>();
      const bump = (k: string, id: string) => perClient.set(k, [...(perClient.get(k) ?? []), id]);
      for await (const [k, e] of each<Entry>('pair:')) {
        if (expired(e)) {
          await store.put(`used:${k.slice(5)}`, e.at);
          await store.delete(k);
        } else {
          live++;
          const id = k.slice(5);
          bump(e.client, id);
          const n = net48(e.client);
          if (n) bump(n, id);
        }
      }
      // Counts first: a long tombstone pass must never leave them stuck high.
      await store.put('meta:count', live);
      for await (const [k] of each<unknown>('client:')) {
        const ids = perClient.get(k.slice('client:'.length)) ?? [];
        if (ids.length) await store.put(k, ids);
        else await store.delete(k);
      }
      for await (const [k, at] of each<number>('used:')) if (Date.now() - at > KEEP_MS) await store.delete(k);
    } finally {
      await schedule(Date.now() + TTL_MS);
    }
  }

  /** `client` is the caller's rate limit identity, set by the Worker. */
  async function pair(method: string, path: string, body: unknown, client = 'local') {
    const parts = path.split('/');
    if (parts.length > 4) return json(404, { error: 'not found' });
    const code = parts[3] ?? '';
    if (method === 'POST' && !code) {
      // The id and the MAC are derived from a secret only the devices know,
      // so the server can not check them; the approving device does.
      const b = body as { id?: unknown; key?: unknown; mac?: unknown };
      if (typeof b?.id !== 'string' || !isMailboxId(b.id) || !isKey(b.key) || !hex(b.mac, 32)) return json(400, { error: 'bad request' });
      const key = cleanKey(b.key);
      // Never reuse an id, live or expired.
      if ((await store.get(`pair:${b.id}`)) || (await store.get(`used:${b.id}`))) return json(409, { error: 'id taken' });
      // Keep the sweep scheduled even when full, so counts always come back down.
      await schedule(Date.now() + TTL_MS);
      // Quota first: it retires this client's expired links, which also
      // lowers the global count checked below.
      const mine = await fresh(await store.get(`client:${client}`));
      const block = net48(client);
      const mine48 = block ? await fresh(await store.get(`client:${block}`)) : [];
      if (mine.length >= MAX_PER_CLIENT || mine48.length >= MAX_PER_48) return json(429, { error: 'too many pending links, wait a few minutes' });
      const n = await count();
      if (n >= MAX_ENTRIES) return json(503, { error: 'busy, try again in a few minutes' });
      await store.put(`pair:${b.id}`, { key, mac: b.mac.toLowerCase(), at: Date.now(), offers: [], client } satisfies Entry);
      await store.put(`client:${client}`, [...mine, b.id]);
      if (block) await store.put(`client:${block}`, [...mine48, b.id]);
      await store.put('meta:count', n + 1);
      await schedule(Date.now() + TTL_MS);
      return json(200, { id: b.id });
    }
    if (!isMailboxId(code)) return json(404, { error: 'not found' });
    const e = await store.get<Entry>(`pair:${code}`);
    if (!e || expired(e)) return json(404, { error: 'not found' });
    if (method === 'GET') return json(200, { key: e.key, mac: e.mac, offers: e.offers });
    if (method === 'POST') {
      const o = body as Partial<Offer>;
      if (
        typeof o?.address !== 'string' ||
        !/^0x[0-9a-fA-F]{40}$/.test(o.address) ||
        !Number.isInteger(o.slot) ||
        (o.slot as number) < 1 ||
        (o.slot as number) > 15 ||
        !isKey(o.recovery) ||
        !hex(o.nonce, 8)
      ) {
        return json(400, { error: 'bad offer' });
      }
      const offer: Offer = { address: o.address.toLowerCase(), slot: o.slot as number, recovery: cleanKey(o.recovery), nonce: o.nonce.toLowerCase() };
      if (!e.offers.some((x) => JSON.stringify(x) === JSON.stringify(offer))) {
        if (e.offers.length >= MAX_OFFERS) return json(409, { error: 'too many offers for this code' });
        e.offers.push(offer);
        // An answered link lives another 15 minutes, so the new device can finish.
        e.at = Date.now();
        await store.put(`pair:${code}`, e);
      }
      return json(200, { ok: true });
    }
    return json(405, { error: 'method not allowed' });
  }

  return { pair, sweep };
}
