// A tiny escaping template. Every interpolated value is HTML-escaped unless it is an Html
// fragment produced by `html` itself. API responses are untrusted; this is the only way the app
// builds markup, and nothing assigns untrusted strings to innerHTML directly.

export class Html {
  readonly s: string;
  constructor(s: string) { this.s = s; }
  toString(): string { return this.s; }
}

const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
export const esc = (v: unknown): string => String(v).replace(/[&<>"'`]/g, c => ESC[c]);

type Part = Html | string | number | bigint | boolean | null | undefined | Part[];

function render(v: Part): string {
  if (v === null || v === undefined || v === false) return '';
  if (v instanceof Html) return v.s;
  if (Array.isArray(v)) return v.map(render).join('');
  return esc(v);
}

export function html(strings: TemplateStringsArray, ...vals: Part[]): Html {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += render(vals[i]) + strings[i + 1];
  return new Html(out);
}

/** For markup the app itself wrote as a constant (never for data). */
export const trusted = (s: string): Html => new Html(s);

/** Only internal hash routes are ever emitted as links. */
export function href(route: string): string {
  if (!route.startsWith('/') || route.startsWith('//')) throw new Error('internal links only');
  return route;
}

/** External links: https only, and always rel=noopener. */
export function extLink(url: string, label: Part): Html {
  if (!/^https:\/\//.test(url)) return html`${label}`;
  return html`<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`;
}

export function mount(el: Element, h: Html): void {
  el.innerHTML = h.s;
}
