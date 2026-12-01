// Grinding on rented RTX 4090s through the vast.ai API alone: no SSH, nothing but HTTPS.
// A port of the parts of pqb/fleet.py that need no shell access to the box.
//
//   work in     `env` on the create request. 32 KB total, so the packet goes as base64(gzip(P)),
//               8-12 KB for a real stage. The boot script rides in `onstart` (16 KB limit).
//   results out the box prints hits on stdout; `PUT /instances/request_logs/{id}/` returns an S3
//               URL with the log.
//   control in  the instance label (about 1012 characters). The box polls its own instance, so
//               the controller can say STOP.
//   safety      the box reads CONTAINER_API_KEY from /proc/1/environ and destroys ITSELF when the
//               controller stops writing the label, or when the cap deadline passes. That key can
//               only act on that box; the user's key never leaves their machine.
//
// Everything a box is given is public: the packet holds curve points, never scalars, and every
// hit it reports is re-derived here (HitChecker) before the vault ever sees it.
import { Packet, Problem, HitChecker, problemTxt, problemFromPacket } from './grind.js';
import { Vast, VastOffer } from './vast.js';

/** A box must boot an image that already contains the compiled grinder at `GRINDER_PATH`: the
 *  CUDA sources are 114 KB, far over vast.ai's 32 KB `env` limit, so they cannot ride along.
 *  There is no default, on purpose: a plain CUDA image would rent cards that can do nothing. */
export const GRINDER_PATH = '/opt/pq/grind';
/** vast.ai's limits, as measured. */
export const LIMITS = { envBytes: 32 * 1024, onstartBytes: 16 * 1024, labelChars: 1012 };

/** Bytes -> base64, with or without Node's Buffer. */
export function toBase64(b: Uint8Array): string {
  if (typeof btoa === 'function') {
    let s = '';
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s);
  }
  return (globalThis as any).Buffer.from(b).toString('base64');
}

async function gzip(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream('gzip');
  const w = cs.writable.getWriter();
  void w.write(data.slice() as Uint8Array<ArrayBuffer>);
  void w.close();
  const parts: Uint8Array[] = [];
  const reader = cs.readable.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value as Uint8Array);
  }
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** The boot script. Small on purpose: everything variable arrives in `env`. */
export function bootScript(o: { deadmanSeconds: number; deadline: number; gpus: number }): string {
  return `#!/bin/sh
set -u
D=${o.deadmanSeconds}; HARD=${o.deadline}; H=$HOME/pq; mkdir -p $H; cd $H
env1() { tr '\\000' '\\n' < /proc/1/environ 2>/dev/null | sed -n "s/^$1=//p" | head -n 1; }
K=\${CONTAINER_API_KEY:-$(env1 CONTAINER_API_KEY)}
I=\${CONTAINER_ID:-$(env1 CONTAINER_ID)}
api() { curl -s -o /tmp/r -w '%{http_code}' -m 30 -X "$1" -H "Authorization: Bearer $K" \\
          -H 'Content-Type: application/json' -d "$3" "https://console.vast.ai/api/v0$2"; }
selfdestroy() { touch $H/STOP; api DELETE "/instances/$I/" '{}' >/dev/null 2>&1; }
# the dead-man switch: the controller keeps the label starting with GO; anything else, or
# silence past the deadline, and this box removes itself. pqb's own key is never here.
( while true; do
    now=$(date +%s)
    [ "$now" -ge "$HARD" ] && { echo "deadline" >> $H/deadman.log; selfdestroy; exit 0; }
    if [ "$(api GET "/instances/$I/" '')" = "200" ]; then
      lab=$(tr -d '\\n' < /tmp/r | sed -n 's/.*"label": *"\\([^"]*\\)".*/\\1/p')
      case "$lab" in
        GO*) echo "$now $lab" > $H/beat ;;
        STOP*) echo "stop" >> $H/deadman.log; selfdestroy; exit 0 ;;
      esac
    fi
    last=$(cut -d' ' -f1 $H/beat 2>/dev/null || echo 0)
    [ $((now - last)) -gt "$D" ] && { echo "silence" >> $H/deadman.log; selfdestroy; exit 0; }
    sleep 20
  done ) &
echo "\${PQ_PACKET:-$(env1 PQ_PACKET)}" | tr -d '\\n' | base64 -d | gzip -d > $H/P.txt || exit 1
echo "@boot problem $(wc -c < $H/P.txt) bytes sha $(sha256sum $H/P.txt | cut -c1-16)"
g=0
while [ $g -lt ${o.gpus} ]; do
  ( i=0
    while [ ! -f $H/STOP ]; do
      CUDA_VISIBLE_DEVICES=$g stdbuf -oL ${GRINDER_PATH} --problem $H/P.txt \\
        --hits /dev/stdout --seconds 3600 2>> $H/err.$g.txt | sed "s/^/@hit /"
      i=$((i + 1)); [ -f $H/STOP ] || sleep 2
    done ) &
  g=$((g + 1))
done
wait
`;
}

export interface FleetOptions {
  gpus: number;
  maxUsd: number;
  /** a Docker image with the grinder built in, at GRINDER_PATH. Required: see GRINDER_PATH. */
  image: string;
  deadmanSeconds?: number;
  /** told before anything is rented; returning false stops */
  confirm?: (plan: FleetPlan) => Promise<boolean>;
  onProgress?: (p: FleetProgress) => void;
  shouldStop?: () => boolean;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export interface FleetPlan {
  offers: VastOffer[]; gpus: number; dollarsPerHour: number; perGpuHour: number;
  capUsd: number; credit: number;
}

export interface FleetProgress {
  kind: 'renting' | 'booting' | 'grinding' | 'solved' | 'stopped';
  stage: number; boxes: number; gpus: number; hits: number; checked: number;
  spentUsd: number; capUsd: number; elapsedS: number; bestDerBytes: number;
}

interface Box { id: number; offer: VastOffer; started: number; logOffset: number; gpus: number }

/** One stage, ground on rented cards and checked here. Resolves with the solved hit, or null if
 *  it was stopped or hit the cap first. Every box is destroyed before this returns, always. */
export class Fleet {
  private boxes: Box[] = [];
  /** what the boxes already destroyed cost: they leave `boxes`, their bill does not */
  private spentDone = 0;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(private readonly vast: Vast, private readonly o: FleetOptions) {
    this.now = o.now ?? (() => Date.now());
    this.sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** Dollars spent so far: the boxes destroyed, plus the ones still running. */
  spentUsd(): number {
    return this.spentDone + this.boxes.reduce((a, b) => a + this.cost(b), 0);
  }

  private cost(b: Box): number {
    return b.offer.dph * Math.max(0, this.now() - b.started) / 3.6e6;
  }

  async plan(): Promise<FleetPlan> {
    const offers = await this.vast.offers();
    const chosen: VastOffer[] = [];
    let n = 0;
    for (const o of offers) {
      if (n >= this.o.gpus) break;
      if (o.gpus > this.o.gpus - n) continue;
      chosen.push(o);
      n += o.gpus;
    }
    const dph = chosen.reduce((a, o) => a + o.dph, 0);
    return {
      offers: chosen, gpus: n, dollarsPerHour: dph, perGpuHour: n ? dph / n : 0,
      capUsd: this.o.maxUsd, credit: await this.vast.credit(),
    };
  }

  /** Grind one stage. Destroys every box before returning, on any path. */
  async grindStage(packet: Packet, prob?: Problem): Promise<{ checker: HitChecker; solved: boolean; stoppedBecause: string | null }> {
    const problem = prob ?? problemFromPacket(packet);
    const checker = new HitChecker(packet, problem);
    const env = toBase64(await gzip(new TextEncoder().encode(problemTxt(problem))));
    if (env.length > LIMITS.envBytes)
      throw new Error(`the work packet is ${env.length} B compressed; vast.ai allows ${LIMITS.envBytes} B of env`);
    if (!this.o.image)
      throw new Error(`no grinder image: rent an image with the CUDA grinder built in at ${GRINDER_PATH} (the sources are too large for vast.ai's 32 KB env)`);
    const plan = await this.plan();
    if (!plan.gpus) throw new Error('no RTX 4090 offers right now');
    if (plan.credit < Math.min(this.o.maxUsd, 1))
      throw new Error(`vast.ai credit is $${plan.credit.toFixed(2)}`);
    if (this.o.confirm && !(await this.o.confirm(plan))) {
      // nothing was rented or agreed to: a caller must not record this stage as bound
      return { checker, solved: false, stoppedBecause: 'not confirmed' };
    }
    const t0 = this.now();
    const deadline = Math.floor(t0 / 1000) + Math.max(600, Math.floor(this.o.maxUsd / Math.max(plan.dollarsPerHour, 0.01) * 3600));
    const deadman = this.o.deadmanSeconds ?? 1800;
    let stoppedBecause: string | null = null;
    try {
      for (const offer of plan.offers) {
        const onstart = bootScript({ deadmanSeconds: deadman, deadline, gpus: offer.gpus });
        if (onstart.length > LIMITS.onstartBytes) throw new Error('boot script too large');
        const id = await this.vast.rent(offer, {
          image: this.o.image, label: 'GO pqb', onstart,
          env: { PQ_PACKET: env },
        });
        this.boxes.push({ id, offer, started: this.now(), logOffset: 0, gpus: offer.gpus });
        this.report(checker, 'renting', packet, t0);
      }
      for (;;) {
        if (this.o.shouldStop?.()) { stoppedBecause = 'stopped'; break; }
        if (this.spentUsd() >= this.o.maxUsd) { stoppedBecause = 'cap'; break; }
        if (this.now() / 1000 > deadline) { stoppedBecause = 'deadline'; break; }
        let live = 0;
        for (const b of this.boxes) {
          const inst = await this.vast.instance(b.id).catch(() => null);
          if (!inst) continue;
          live++;
          // the heartbeat the box's dead-man switch watches
          await this.vast.setLabel(b.id, `GO ${Math.floor(this.now() / 1000)}`).catch(() => {});
          if (inst.actual_status !== 'running') continue;
          for (const line of await this.vast.logLines(b.id).catch(() => [] as string[])) {
            if (!line.startsWith('@hit ')) continue;
            checker.check(line.slice(5).trim());       // throws if the box is wrong or lying
          }
        }
        this.report(checker, live ? 'grinding' : 'booting', packet, t0);
        if (checker.bestFull) { stoppedBecause = null; break; }
        await this.sleep(15000);
      }
    } finally {
      await this.destroyAll();
    }
    this.report(checker, checker.bestFull ? 'solved' : 'stopped', packet, t0);
    return { checker, solved: checker.bestFull, stoppedBecause };
  }

  private report(ck: HitChecker, kind: FleetProgress['kind'], p: Packet, t0: number) {
    this.o.onProgress?.({
      kind, stage: p.stage, boxes: this.boxes.length,
      gpus: this.boxes.reduce((a, b) => a + b.gpus, 0),
      hits: ck.checked, checked: ck.checked, spentUsd: Math.round(this.spentUsd() * 1e4) / 1e4,
      capUsd: this.o.maxUsd, elapsedS: Math.round((this.now() - t0) / 1000),
      bestDerBytes: ck.stats().bestDerBytes,
    });
  }

  /** Destroy every box, and say so only when vast.ai confirms none is left. */
  async destroyAll(): Promise<{ destroyed: number[]; leftover: number[] }> {
    const ids = this.boxes.map((b) => b.id);
    for (const id of ids) {
      await this.vast.setLabel(id, 'STOP pqb').catch(() => {});
      await this.vast.destroy(id).catch(() => {});
    }
    // no listing means unconfirmed, never "all gone": report every box as possibly left over
    const live = await this.vast.instances().catch(() => null);
    const leftover = live === null ? ids
      : ids.filter((id) => live.some((i) => Number(i.id) === id));
    for (const b of this.boxes) if (!leftover.includes(b.id)) this.spentDone += this.cost(b);
    this.boxes = this.boxes.filter((b) => leftover.includes(b.id));
    return { destroyed: ids.filter((i) => !leftover.includes(i)), leftover };
  }
}
