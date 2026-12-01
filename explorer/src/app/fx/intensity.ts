// Backdrop intensity per page, set before the backdrop module has loaded; it reads this on start.

export let backdropTarget = 1;
const listeners = new Set<(v: number) => void>();

export function setBackdropIntensity(v: number): void {
  backdropTarget = v;
  for (const l of listeners) l(v);
}

export function onBackdropIntensity(l: (v: number) => void): void { listeners.add(l); }
