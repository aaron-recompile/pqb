// Entry point: layout, search, routing.

import { isHex } from '../lib/bytes.ts';
import { REPO_URL, WHITEPAPER_URL } from '../pq/brand.ts';
import { html, mount } from './html.ts';
import type { Html } from './html.ts';
import { networks } from './networks.ts';
import { legacyHash, navigate, parseRoute, route, use } from './state.ts';
import { errorBox, loading, showTab } from './components.ts';
import { ICON_DEFS, icon } from './fx/icons.ts';
import { enhance } from './fx/effects.ts';
import { setBackdropIntensity } from './fx/intensity.ts';
import { fillUsd, market } from './pricing.ts';
import { loadIndex } from './store.ts';
import { homePage } from './pages/home.ts';
import { txPage } from './pages/tx.ts';
import { lockPage } from './pages/lock.ts';
import { blockPage } from './pages/block.ts';
import { addressPage } from './pages/address.ts';
import { decodePage } from './pages/decode.ts';
import { configsPage } from './pages/configs.ts';
import { learnPage } from './pages/learn.ts';
import { decodeLockAddress, isLockAddress } from '../pq/lockaddr.ts';
import { card, entryFor } from '../../worker/preview.ts';

export interface PageCtx {
  net: string;
  arg: string;
  /** replace the page body; ignored if the user navigated away meanwhile */
  render: (h: Html) => void;
  /** true once the user has navigated elsewhere */
  stale: () => boolean;
  /** the page's click handler (delegated from #page; replaced on every navigation) */
  onClick: (fn: (e: MouseEvent, target: HTMLElement) => void) => void;
  onInput: (fn: (e: Event, target: HTMLElement) => void) => void;
}

let navSeq = 0;
/** The first page's <title> was written by the Worker, which already had the index in hand. */
let firstTitle = true;

/** The tab title for this route, worded as the Worker's social card (worker/preview.ts). */
function retitle(net: string, page: string, arg: string, seq: number): void {
  const path = location.pathname;
  document.title = card(path).title;
  if (page !== 'tx' && page !== 'address') return;
  const hash = page !== 'address' ? null : /^[0-9a-f]{64}$/i.test(arg) ? arg.toLowerCase() : decodeLockAddress(arg)?.scriptHash ?? null;
  void loadIndex(use(net).net).then(idx => {
    const entry = entryFor(path, idx.entries, hash);
    if (entry && seq === navSeq) document.title = card(path, entry).title;
  }).catch(() => {});
}
let pageClick: ((e: MouseEvent, t: HTMLElement) => void) | null = null;
let pageInput: ((e: Event, t: HTMLElement) => void) | null = null;

/**
 * Load timings in ms, readable from `document.documentElement.dataset.perf`: `js` bundle running,
 * `shell` header up, `page` content in the DOM, plus the browser's first contentful paint.
 */
const marks: string[] = [];
function stamp(name: string): void {
  marks.push(`${name}=${Math.round(performance.now())}`);
  const fcp = performance.getEntriesByType?.('paint').find(e => e.name === 'first-contentful-paint');
  document.documentElement.dataset.perf = (fcp ? `fcp=${Math.round(fcp.startTime)} ` : '') + marks.join(' ');
}
stamp('js');

function layout(net: string): Html {
  const nets = networks();
  return html`
  <header class="top">
    <a class="brand" href="${route(net)}">${icon.logo()}<span class="brand-name">PQB<span class="dim"> Explorer</span></span></a>
    <nav class="nav">
      <a data-nav="learn" href="${route(net, 'learn')}">How it works</a>
      <a href="${WHITEPAPER_URL}" target="_blank" rel="noopener">Whitepaper</a>
    </nav>
    <form class="search" id="search" autocomplete="off">
      <span class="search-ico">${icon.search()}</span>
      <input id="q" type="search" spellcheck="false" placeholder="Search transaction, block, or address" aria-label="Search">
      <kbd class="search-kbd">/</kbd>
    </form>
    <div class="netsel" id="netsel">
      <button type="button" class="netsel-btn" id="netbtn" aria-haspopup="true" aria-expanded="false" aria-label="Network">
        <span class="net-dot" aria-hidden="true"></span><span class="netsel-name">${use(net).net.name}</span>${icon.caret()}
      </button>
      <div class="netsel-menu" id="netmenu" role="menu" hidden>
        ${nets.map(n => html`<a class="netsel-opt${n.id === net ? ' on' : ''}" role="menuitem" href="${route(n.id)}" style="--nd: ${n.color}"${n.id === net ? html` aria-current="true"` : ''}><span class="netsel-odot" aria-hidden="true"></span><span class="netsel-oname">${n.name}</span><span class="netsel-tick" aria-hidden="true">${n.id === net ? icon.check() : ''}</span></a>`)}
      </div>
    </div>
    <a class="gh-link" href="${REPO_URL}" target="_blank" rel="noopener" aria-label="GitHub repository" title="GitHub repository">${icon.github()}</a>
  </header>
  ${ICON_DEFS}
  <main id="page"></main>
  <footer class="foot">
    <nav class="foot-tools"><a data-nav="decode" href="${route(net, 'decode')}">Decode a script or transaction</a><a href="${REPO_URL}" rel="noopener">Source, CLI and SDKs</a><a href="${WHITEPAPER_URL}" rel="noopener">Whitepaper</a></nav>
    <div class="foot-by">Developed by <a href="https://www.fireblocks.com" rel="noopener">Fireblocks</a></div>
  </footer>
`;
}

/** The network menu: real links rather than a <select>, so they style and cmd-click. */
let netBound = false;
function setNetOpen(on: boolean): void {
  const sel = document.getElementById('netsel'), btn = document.getElementById('netbtn');
  const menu = document.getElementById('netmenu') as HTMLElement | null;
  if (!sel || !btn || !menu) return;
  sel.classList.toggle('open', on);
  btn.setAttribute('aria-expanded', String(on));
  menu.hidden = !on;
}
function bindNetsel(): void {
  const btn = document.getElementById('netbtn');
  // the button is rebuilt with the shell; document-level listeners attach once
  btn?.addEventListener('click', e => {
    e.stopPropagation();
    setNetOpen(!document.getElementById('netsel')?.classList.contains('open'));
  });
  if (netBound) return;
  netBound = true;
  document.addEventListener('click', () => setNetOpen(false));
  document.addEventListener('keydown', e => { if (e.key === 'Escape') setNetOpen(false); });
}

async function search(net: string, q: string): Promise<void> {
  q = q.trim();
  if (!q) return;
  const { api } = use(net);
  if (/^\d{1,7}$/.test(q)) { navigate(route(net, 'block/' + q)); return; }
  if (isHex(q, 32)) {
    const h = q.toLowerCase();
    // a txid, a block hash, or a lock’s script hash: ask the API which
    if (/^0{8}/.test(h)) { navigate(route(net, 'block/' + h)); return; }
    try { await api.tx(h); navigate(route(net, 'tx/' + h)); return; } catch { /* not a tx */ }
    try { await api.block(h); navigate(route(net, 'block/' + h)); return; } catch { /* not a block */ }
    navigate(route(net, 'lock/' + h));
    return;
  }
  if (isHex(q) && q.length > 64) {
    sessionStorage.setItem('pqb-explorer.decode', q);
    navigate(route(net, 'decode'));
    return;
  }
  if (/^[a-zA-Z0-9]{25,90}$/.test(q)) { navigate(route(net, 'address/' + q)); return; }
  alert('Not a transaction id, block height or hash, address, or hex.');
}

let shellNet = '';

async function start(): Promise<void> {
  const legacy = legacyHash(location.hash);
  if (legacy) { history.replaceState(null, '', legacy); }
  const { net, page, arg } = parseRoute(location.pathname);
  if (!networks().some(n => n.id === net)) { navigate(route('mainnet')); return; }
  if (shellNet !== net + use(net).net.api) {
    shellNet = net + use(net).net.api;
    mount(document.getElementById('app')!, layout(net));
    document.getElementById('search')!.addEventListener('submit', e => {
      e.preventDefault();
      const q = document.getElementById('q') as HTMLInputElement;
      search(parseRoute(location.pathname).net, q.value).then(() => { q.value = ''; });
    });
    bindNetsel();
    const pg = document.getElementById('page')!;
    pg.addEventListener('click', e => pageClick?.(e, e.target as HTMLElement));
    pg.addEventListener('input', e => pageInput?.(e, e.target as HTMLElement));
    stamp('shell');
  }
  // the shell is up: stand down the boot guard in index.html
  (globalThis as Record<string, unknown>).__pqbBooted = true;
  document.documentElement.style.setProperty('--net', use(net).net.color);
  const el = document.getElementById('page')!;
  const seq = ++navSeq;
  pageClick = null;
  pageInput = null;
  el.classList.remove('no-fade');           // a page may redraw itself without the fade (home paging)
  const ctx: PageCtx = {
    net, arg, render: h => { if (seq === navSeq) { mount(el, h); enhance(el); stamp('page'); } }, stale: () => seq !== navSeq,
    onClick: fn => { if (seq === navSeq) pageClick = fn; },
    onInput: fn => { if (seq === navSeq) pageInput = fn; },
  };
  mount(el, loading());
  window.scrollTo(0, 0);
  const pages: Record<string, (c: PageCtx) => Promise<void>> = {
    // /address/<64 hex> is a post-quantum lock (its id is the sha256 of the script); anything else is an address
    '': homePage, tx: txPage, block: blockPage, address: c => (/^[0-9a-f]{64}$/i.test(c.arg) || isLockAddress(c.arg) ? lockPage(c) : addressPage(c)),
    decode: decodePage, configs: configsPage, learn: learnPage,
  };
  // Start the price and (for the pages that use it) the index without waiting: USD amounts fill
  // in later so a third-party API doesn't gate the first paint.
  const price = market().catch(() => null);
  if (page === '' || page === 'block') void loadIndex(use(net).net).catch(() => {});
  void price.then(() => fillUsd(document));
  const fn = pages[page];
  document.documentElement.dataset.page = page || 'home';
  if (firstTitle) firstTitle = false; else retitle(net, page, arg, seq);
  document.querySelectorAll('.nav [data-nav]').forEach(a => a.classList.toggle('active', (a as HTMLElement).dataset.nav === (page || 'home')));
  setBackdropIntensity(page === '' ? 0.72 : page === 'learn' || page === 'configs' ? 0.6 : 0.42);
  try {
    if (!fn) ctx.render(html`<h1>Not found</h1><p>No page called “${page}”. <a href="${route(net)}">Back to the explorer</a></p>`);
    else await fn(ctx);
  } catch (e) {
    console.error(e);
    ctx.render(errorBox(e));
  }
}

// tabs, anywhere
document.addEventListener('click', e => {
  const t = (e.target as HTMLElement).closest('[data-tab-group]') as HTMLElement | null;
  if (t) showTab(t.dataset.tabGroup!, t.dataset.tab!);
});
// a tab bar that scrolls sideways (phones) drops its edge fade once it reaches the end
document.addEventListener('scroll', e => {
  const b = e.target as HTMLElement;
  if (b.classList?.contains('tab-bar')) b.classList.toggle('at-end', b.scrollLeft + b.clientWidth >= b.scrollWidth - 4);
}, { capture: true, passive: true });

// click-to-copy, anywhere
document.addEventListener('click', e => {
  const t = (e.target as HTMLElement).closest('[data-copy]') as HTMLElement | null;
  if (!t) return;
  const x = (e as MouseEvent).clientX, y = (e as MouseEvent).clientY;
  navigator.clipboard?.writeText(t.dataset.copy ?? '').then(() => {
    t.classList.add('copied');
    setTimeout(() => t.classList.remove('copied'), 900);
    // a small "Copied" by the pointer, so it's clear even where the value is clipped
    const n = document.createElement('div');
    n.className = 'copied-toast'; n.textContent = 'Copied';
    n.style.left = `${x}px`; n.style.top = `${y}px`;
    document.body.appendChild(n);
    setTimeout(() => n.remove(), 1100);
  });
});

// Double-clicking a flow caption selects the whole address, not just one of its two lines.
document.addEventListener('dblclick', e => {
  const t = (e.target as Element | null)?.closest?.('text.tf-label') as SVGTextElement | null;
  if (!t) return;
  const sel = getSelection();
  if (!sel) return;
  const r = document.createRange();
  r.selectNodeContents(t);
  sel.removeAllRanges();
  sel.addRange(r);
});

// Real paths: intercept internal links, and re-render on back/forward.
document.addEventListener('click', e => {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const a = (e.target as HTMLElement).closest('a[href]') as HTMLAnchorElement | null;
  if (!a || a.target === '_blank' || a.hasAttribute('download')) return;
  // SVG <a> elements expose href as an object; read the attribute
  const url = new URL(a.getAttribute('href') ?? '', location.href);
  if (url.origin !== location.origin) return;
  e.preventDefault();
  navigate(url.pathname + url.search);
});
window.addEventListener('popstate', start);
window.addEventListener('pq:navigate', start);
// "/" focuses search, like most explorers
document.addEventListener('keydown', e => {
  if (e.key !== '/' || e.metaKey || e.ctrlKey) return;
  const t = e.target as HTMLElement;
  if (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable) return;
  e.preventDefault();
  (document.getElementById('q') as HTMLInputElement | null)?.focus();
});
start().catch(e => {
  // everything before the page function runs outside start()'s own try/catch
  console.error(e);
  const el = document.getElementById('page');
  if (el) mount(el, errorBox(e));
}).then(() => {
  // The GPU backdrop is decoration: load vgpu only after the first page has rendered.
  const c = document.getElementById('backdrop') as HTMLCanvasElement | null;
  if (c) setTimeout(() => { import('./fx/backdrop.ts').then(m => m.mountBackdrop(c)).catch(() => c.remove()); }, 60);
});
