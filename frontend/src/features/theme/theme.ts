export type Theme = 'dark' | 'light';
const storageKey = 'mullvadDash.theme';
const changeEvent = 'exitflow:theme-change';

export function readTheme(): Theme {
  try { return localStorage.getItem(storageKey) === 'light' ? 'light' : 'dark'; }
  catch { return 'dark'; }
}

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  window.dispatchEvent(new Event(changeEvent));
}

export function setTheme(theme: Theme) {
  try { localStorage.setItem(storageKey, theme); } catch { /* Keep the control usable when storage is unavailable. */ }
  applyTheme(theme);
}

export function subscribeTheme(callback: () => void) {
  window.addEventListener(changeEvent, callback);
  return () => window.removeEventListener(changeEvent, callback);
}

export function initializeTheme() {
  applyTheme(readTheme());
  const reset = () => setTheme('dark');
  const sync = (event: StorageEvent) => {
    if (event.key === storageKey || event.key === null) applyTheme(readTheme());
  };
  window.addEventListener('exitflow:factory-reset', reset);
  window.addEventListener('storage', sync);
  return () => {
    window.removeEventListener('exitflow:factory-reset', reset);
    window.removeEventListener('storage', sync);
  };
}
