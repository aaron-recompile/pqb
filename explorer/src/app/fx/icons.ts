// Inline SVG icons: crisp at any size, themable with currentColor and one shared gradient.

import type { Html } from '../html.ts';
import { trusted } from '../html.ts';

const svg = (body: string, cls = '', size = 20) =>
  trusted(`<svg class="ico ${cls}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`);

/** The gradient every "hero" icon strokes with; put once in the page. */
export const ICON_DEFS: Html = trusted(`<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
  <linearGradient id="g-brand" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#E4E9F2"/><stop offset=".5" stop-color="#678BFF"/><stop offset="1" stop-color="#4568F3"/></linearGradient>
  <linearGradient id="g-ok" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7ef0c0"/><stop offset="1" stop-color="#3bcc8a"/></linearGradient>
</defs></svg>`);

export const icon = {
  logo: (size = 26) => trusted(`<svg class="logo-mark" width="${size}" height="${size}" viewBox="0 0 32 32" aria-hidden="true">
    <defs><linearGradient id="g-logo" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#E4E9F2"/><stop offset=".55" stop-color="#678BFF"/><stop offset="1" stop-color="#4568F3"/></linearGradient></defs>
    <path d="M16 2.5 27.7 9.25v13.5L16 29.5 4.3 22.75V9.25Z" fill="none" stroke="url(#g-logo)" stroke-width="2"/>
    <path d="M16 8.5 22.5 12.25v7.5L16 23.5 9.5 19.75v-7.5Z" fill="url(#g-logo)" opacity=".22"/>
    <circle cx="16" cy="14.6" r="2.4" fill="url(#g-logo)"/><path d="M16 16.6v3.6" stroke="url(#g-logo)" stroke-width="2.2" stroke-linecap="round"/></svg>`),
  /** A padlock whose shackle lifts when the element has class "open" (animated in CSS). */
  lock: (open: boolean, size = 44) => trusted(`<svg class="ico-lock ${open ? 'is-open' : ''}" width="${size}" height="${size}" viewBox="0 0 48 48" aria-hidden="true">
    <path class="shackle" d="M15 21v-6a9 9 0 0 1 18 0v6" fill="none" stroke="url(#g-brand)" stroke-width="3.2" stroke-linecap="round"/>
    <rect x="9.5" y="21" width="29" height="21" rx="6" fill="rgba(103,139,255,.16)" stroke="url(#g-brand)" stroke-width="2.4"/>
    <circle cx="24" cy="30" r="2.6" fill="url(#g-brand)"/><path d="M24 32.2v4" stroke="url(#g-brand)" stroke-width="2.6" stroke-linecap="round"/></svg>`),
  search: () => svg('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>'),
  copy: () => svg('<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5 15V6.5A1.5 1.5 0 0 1 6.5 5H15"/>', '', 15),
  check: () => svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>', '', 16),
  alert: () => svg('<path d="M12 3 2.5 20h19Z"/><path d="M12 10v4.5M12 17.5v.01"/>', '', 16),
  x: () => svg('<path d="m6 6 12 12M18 6 6 18"/>', '', 16),
  info: () => svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>', '', 16),
  cube: () => svg('<path d="M12 2.8 20.5 7.5v9L12 21.2 3.5 16.5v-9Z"/><path d="m3.8 7.7 8.2 4.6 8.2-4.6M12 12.3v8.8"/>'),
  bolt: () => svg('<path d="M13 2.5 4.5 13.5H12L11 21.5 19.5 10.5H12Z"/>'),
  shield: () => svg('<path d="M12 2.8 19.5 6v5.5c0 4.6-3.1 8.5-7.5 9.7-4.4-1.2-7.5-5.1-7.5-9.7V6Z"/><path d="m8.7 12 2.3 2.3 4.4-4.6"/>'),
  grind: () => svg('<rect x="3.5" y="6" width="17" height="12" rx="2.5"/><path d="M7.5 10h2M7.5 14h2M12.5 10h4M12.5 14h4"/>'),
  key: () => svg('<circle cx="8" cy="15" r="4.2"/><path d="m11 12 8.5-8.5M16 7l2.5 2.5M14 9l1.8 1.8"/>'),
  arrow: () => svg('<path d="M5 12h14M13 6l6 6-6 6"/>', '', 16),
  caret: () => svg('<path d="m7 10 5 5 5-5"/>', '', 16),
  play: () => svg('<path d="M8 5.5v13l10.5-6.5Z" fill="currentColor" stroke="none"/>', '', 18),
  pause: () => svg('<path d="M8 5.5v13M16 5.5v13" stroke-width="3"/>', '', 18),
  restart: () => svg('<path d="M4.5 12a7.5 7.5 0 1 0 2.2-5.3"/><path d="M4.5 4.5v4h4"/>', '', 18),
  github: (size = 20) => trusted(`<svg class="ico" width="${size}" height="${size}" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>`),
  spark: () => svg('<path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M6 18l2.5-2.5M15.5 8.5 18 6"/>'),
};
