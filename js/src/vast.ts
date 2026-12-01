// vast.ai's REST API. Mirrors pqb/vast.py. Direct by default; `relay` routes the same calls
// through a pqb relay (pqb/relay/), which browser code needs: vast.ai's CORS policy admits only
// its own web origin. The key goes only in the Authorization header, to vast.ai or the chosen
// relay, and is kept out of every error message.
export const VAST_API = 'https://console.vast.ai/api/v0';
/** vast.ai moved the account listing to v1 in November 2026; v0's answers HTTP 410 there. */
export const VAST_API_V1 = 'https://console.vast.ai/api/v1';

type Fetch = typeof fetch;

/** The https origin of a relay URL (no `URL` global needed: some sandboxes lack one). */
export function relayOrigin(url: string): string {
  const m = /^https:\/\/([a-z0-9.-]+\.[a-z]{2,}|localhost)(:\d{1,5})?(\/.*)?$/i.exec(url.trim());
  if (!m) throw new Error('the relay must be https');
  return `https://${m[1].toLowerCase()}${m[2] ?? ''}`;
}

export class Vast {
  readonly base: string;

  constructor(private readonly key: string,
    opts: { relay?: string | null; fetch?: Fetch } = {}) {
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('not a vast.ai API key');
    this.base = opts.relay ? relayOrigin(opts.relay) : VAST_API;
    this.fetchFn = opts.fetch ?? ((...a: Parameters<Fetch>) => fetch(...a));
  }

  private readonly fetchFn: Fetch;
  get viaRelay(): boolean { return this.base !== VAST_API; }

  private async call(method: string, path: string, body?: unknown, pathPrefix?: string,
    v1 = false): Promise<any> {
    if (pathPrefix) path = pathPrefix + path.replace(/^\/instances\//, '');
    // a relay forwards /v1/... to vast.ai's v1 API; direct calls go to the v1 root
    const root = !v1 ? this.base : this.viaRelay ? this.base + '/v1' : VAST_API_V1;
    let res: Response;
    try {
      res = await this.fetchFn(root + path, {
        method,
        headers: { Authorization: `Bearer ${this.key}`, 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (e) {
      const where = this.viaRelay ? `the relay (${this.base})` : 'vast.ai';
      const hint = this.viaRelay ? '' : ' (in a browser, vast.ai cannot be read directly: set a relay)';
      throw new Error(`cannot reach ${where}${hint}: ${(e as Error).message.split(this.key).join('***')}`);
    }
    if (!res.ok) throw new Error(`vast.ai ${method} ${path.split('?')[0]}: HTTP ${res.status}`);
    return res.json();
  }

  async credit(): Promise<number> {
    // credit plus balance, as pqb/vast.py counts it
    const u = await this.call('GET', '/users/current/');
    return (Number(u?.credit) || 0) + (Number(u?.balance) || 0);
  }

  /** On-demand, verified RTX 4090 offers, cheapest first per GPU. The machine filters are
   *  pqb/vast.py's: a host whose driver is older than CUDA 12.4 cannot run the grinder. */
  async offers(maxPricePerGpu = 0.6, minReliability = 0.98, limit = 64, minCuda = 12.4) {
    const q = {
      gpu_name: { eq: 'RTX 4090' }, rentable: { eq: true }, rented: { eq: false },
      verified: { eq: true }, external: { eq: false },
      reliability2: { gte: minReliability }, cuda_max_good: { gte: minCuda },
      dph_total: { lte: maxPricePerGpu * 8 },
      type: 'on-demand', order: [['dph_total', 'asc']], limit,
    };
    const rows = ((await this.call('POST', '/bundles/', q)).offers ?? []) as any[];
    return rows.map((o): VastOffer => ({ id: Number(o.id), gpus: Number(o.num_gpus),
      dph: Number(o.dph_total), perGpu: Number(o.dph_total) / Number(o.num_gpus),
      where: String(o.geolocation ?? '') }))
      .filter((o) => Number.isSafeInteger(o.id) && o.id > 0 && Number.isInteger(o.gpus) &&
        o.gpus >= 1 && o.dph > 0 && o.perGpu <= maxPricePerGpu)
      .sort((a, b) => a.perGpu - b.perGpu);
  }

  /** Every instance on the account: the paginated v1 listing, else v0. A missing `instances`
   *  key is an error, never an empty account. */
  async instances(): Promise<any[]> {
    let v1err: unknown;
    try {
      const rows: any[] = [];
      let token: string | null = null;
      for (let page = 0; page < 400; page++) {
        const q: string[] = ['select_filters=%7B%7D', 'limit=25',
          'order_by=' + encodeURIComponent('[{"col":"id","dir":"asc"}]')];
        if (token) q.push('after_token=' + encodeURIComponent(token));
        const got = await this.call('GET', '/instances/?' + q.join('&'), undefined, undefined, true);
        if (!Array.isArray(got?.instances)) throw new Error('vast.ai v1 listing had no instances');
        rows.push(...got.instances);
        token = got.next_token ?? null;
        if (!token) return rows;
      }
      throw new Error('vast.ai v1 listing kept paging');
    } catch (e) {
      if (/HTTP 40[13]\b/.test(String((e as Error).message))) throw e;
      v1err = e;
    }
    const got = await this.call('GET', '/instances/?owner=me').catch((e) => {
      throw new Error(`${(v1err as Error).message}; v0: ${(e as Error).message}`);
    });
    if (!Array.isArray(got?.instances)) throw new Error('vast.ai listing had no instances');
    return got.instances;
  }

  async instance(id: number): Promise<any | null> {
    const got = (await this.call('GET', `/instances/${this.id(id)}/?owner=me`)).instances;
    return got && typeof got === 'object' && !Array.isArray(got) ? got : null;
  }

  /** Rent one offer. Work rides in `env`, the boot script in `onstart`, control in the label. */
  async rent(offer: VastOffer, o: { image: string; onstart: string; label: string;
    env?: Record<string, string>; diskGb?: number }): Promise<number> {
    const envBytes = Object.entries(o.env ?? {}).reduce((a, [k, v]) => a + k.length + v.length, 0);
    if (envBytes > 32 * 1024) throw new Error(`env is ${envBytes} B; vast.ai allows 32 KB`);
    if (o.onstart.length > 16 * 1024) throw new Error('onstart is over vast.ai\'s 16 KB limit');
    const out = await this.call('PUT', `/asks/${this.id(offer.id)}/`, {
      client_id: 'me', image: o.image, disk: o.diskGb ?? 16, label: o.label, onstart: o.onstart,
      runtype: 'ssh_direc ssh_proxy', env: o.env ?? {}, cancel_unavail: true,
    });
    const id = out?.new_contract;
    if (!out?.success || !id)
      throw new Error(`vast.ai did not rent offer ${offer.id}: ${out?.msg ?? out?.error ?? 'no reason given'}`);
    return Number(id);
  }

  /** The instance label, which is also how a box is told to stop (it polls its own instance). */
  async setLabel(id: number, label: string): Promise<void> {
    if (label.length > 1012) throw new Error('a vast.ai label holds about 1012 characters');
    await this.call('PUT', `/instances/${this.id(id)}/`, { label });
  }

  /** The box's stdout since `from`, through vast.ai's log upload. Returns whole lines. */
  async logLines(id: number, tail = 2000): Promise<string[]> {
    const r = await this.call('PUT', `/instances/${this.id(id)}/`, { tail: String(tail) },
      '/instances/request_logs/');
    const url = r?.result_url;
    if (typeof url !== 'string' || !url.startsWith('https://')) return [];
    for (let attempt = 0; attempt < 6; attempt++) {
      const res = await this.fetchFn(url).catch(() => null);
      if (res?.ok) {
        const body = await res.text();
        const seen = this.logSeen.get(id) ?? new Set<string>();
        const fresh: string[] = [];
        for (const line of body.split('\n')) {
          const t = line.trim();
          if (!t || seen.has(t)) continue;
          seen.add(t);
          fresh.push(t);
        }
        if (seen.size > 200_000) seen.clear();
        this.logSeen.set(id, seen);
        return fresh;
      }
      await new Promise((r2) => setTimeout(r2, 2000));
    }
    return [];
  }

  private readonly logSeen = new Map<number, Set<string>>();

  private id(v: number): number {
    if (!Number.isSafeInteger(v) || v <= 0) throw new Error('bad vast.ai id');
    return v;
  }

  async destroy(id: number): Promise<void> {
    await this.call('DELETE', `/instances/${this.id(id)}/`, {});
  }
}

export interface VastOffer { id: number; gpus: number; dph: number; perGpu: number; where: string }
