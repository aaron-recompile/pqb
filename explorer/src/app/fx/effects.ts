// Small interaction effects applied after every render: a spotlight that follows the pointer
// across cards, numbers that count up the first time they scroll into view, and sections that
// rise in. All of it is decoration; with prefers-reduced-motion only the spotlight remains.

import { annotate } from '../glossary.ts';


let spotBound = false;
function bindSpotlight(): void {
  if (spotBound) return;
  spotBound = true;
  let pending: PointerEvent | null = null;
  addEventListener('pointermove', e => {
    if (!pending) requestAnimationFrame(() => {
      const ev = pending!;
      pending = null;
      const el = (ev.target as Element | null)?.closest?.('.glow') as HTMLElement | null;
      if (!el) return;
      const r = el.getBoundingClientRect();
      el.style.setProperty('--mx', `${ev.clientX - r.left}px`);
      el.style.setProperty('--my', `${ev.clientY - r.top}px`);
    });
    pending = e;
  }, { passive: true });
}


// Tooltips for glossary terms: instant, styled, and keyboard-reachable (focus shows them too).
let tipBound = false;
function bindTooltips(): void {
  if (tipBound) return;
  tipBound = true;
  const tip = document.createElement('div');
  tip.className = 'tip';
  tip.setAttribute('role', 'tooltip');
  document.body.appendChild(tip);
  let cur: HTMLElement | null = null;
  let shownAt = 0;
  const show = (el: HTMLElement) => {
    cur = el; shownAt = performance.now();
    tip.textContent = el.dataset.tip ?? '';
    tip.classList.add('on');
    const r = el.getBoundingClientRect(), w = Math.min(340, innerWidth - 24);
    tip.style.maxWidth = `${w}px`;
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let x = r.left + r.width / 2 - tw / 2;
    x = Math.max(12, Math.min(x, innerWidth - tw - 12));
    const above = r.top - th - 10 > 8;
    tip.style.left = `${x}px`;
    tip.style.top = `${above ? r.top - th - 10 : r.bottom + 10}px`;
    tip.dataset.side = above ? 'top' : 'bottom';
  };
  const hide = () => { cur = null; tip.classList.remove('on'); };
  document.addEventListener('pointerover', e => { const el = (e.target as Element).closest?.('[data-tip]') as HTMLElement | null; if (el && el !== cur) show(el); else if (!el && cur) hide(); });
  document.addEventListener('focusin', e => { const el = (e.target as Element).closest?.('[data-tip]') as HTMLElement | null; if (el) show(el); });
  document.addEventListener('focusout', hide);
  // touch screens: a tap on something with a tip shows it; a tap anywhere else hides it
  document.addEventListener('click', e => {
    const el = (e.target as Element).closest?.('[data-tip]') as HTMLElement | null;
    // a tap fires pointerover (which shows the tip) then click: only a second tap closes it
    if (el) { if (cur === el && tip.classList.contains('on') && performance.now() - shownAt > 400) hide(); else show(el); }
    else if (cur) hide();
  }, true);
  addEventListener('scroll', hide, { passive: true });
}


/** Other modules register what they need to mount after every render (replays, grind demos). */
export const enhancers: ((root: Element) => void)[] = [];

export function enhance(root: Element): void {
  for (const f of enhancers) { try { f(root); } catch (e) { console.error(e); } }
  try { annotate(root); } catch (e) { console.error(e); }
  bindSpotlight();
  bindTooltips();
  root.querySelectorAll('.card, .stat, .tabs, .pq-hero, .how3, .cube').forEach(e => e.classList.add('glow'));
  // Content appears as it is: no scroll-triggered reveals or count-ups.
}

/** Script breakdown: hovering a section card or a bar segment lights up both. */
enhancers.push(root => {
  root.querySelectorAll<HTMLElement>('.sb:not([data-bound])').forEach(sb => {
    sb.dataset.bound = '1';
    const set = (i: string | null) => sb.querySelectorAll<HTMLElement>('[data-sb]').forEach(e => e.classList.toggle('on', e.dataset.sb === i));
    sb.addEventListener('pointerover', e => set((e.target as Element).closest<HTMLElement>('[data-sb]')?.dataset.sb ?? null));
    sb.addEventListener('pointerleave', () => set(null));
    sb.addEventListener('focusin', e => set((e.target as Element).closest<HTMLElement>('[data-sb]')?.dataset.sb ?? null));
    // the explanations stay folded until the bar is clicked or tapped (a tap on a segment also
    // lights that part's card once they are open)
    const bar = sb.querySelector<HTMLElement>('.sb-bar'), cards = sb.querySelector<HTMLElement>('.sb-cards');
    if (!bar || !cards) return;
    const toggle = () => {
      cards.hidden = !cards.hidden;
      sb.classList.toggle('sb-open', !cards.hidden);
      bar.setAttribute('aria-expanded', String(!cards.hidden));
    };
    bar.addEventListener('click', e => {
      toggle();
      const i = (e.target as Element).closest<HTMLElement>('[data-sb]')?.dataset.sb;
      if (i !== undefined && !cards.hidden) set(i);
    });
    bar.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  });
});
