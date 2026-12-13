import { Injectable, signal } from '@angular/core';

/** The user's explicit choice; `system` follows `prefers-color-scheme`. */
export type ThemePreference = 'system' | 'light' | 'dark';

/** The mode the page renders in. */
export type ThemeMode = 'light' | 'dark';

/**
 * Storage key of the explicit theme choice. index.html reads the same key in an inline script
 * before the first paint, so a stored choice never flashes the wrong theme. Keep both in sync.
 */
export const THEME_STORAGE_KEY = 'identity-ui.theme';

/**
 * Dark/light mode of the identity ClientApp on the Deep Sea theme (AB#8540, Feature AB#8537).
 *
 * Dark is the default. Without a stored choice the OS preference decides (the theme's
 * `prefers-color-scheme` rules do that in CSS; no attribute is set). An explicit choice is
 * persisted in localStorage and written as `data-theme` on `<html>`, which the theme's
 * `:root[data-theme="light"]` / `:root:not([data-theme="dark"])` rules honour.
 */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  readonly preference = signal<ThemePreference>('system');
  readonly mode = signal<ThemeMode>('dark');

  private mediaQuery: MediaQueryList | null = null;

  constructor() {
    this.preference.set(this.readStoredPreference());
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      this.mediaQuery = window.matchMedia('(prefers-color-scheme: light)');
      this.mediaQuery.addEventListener?.('change', () => this.apply());
    }
    this.apply();
  }

  /** Switches between light and dark and persists the choice. */
  toggle(): void {
    this.setPreference(this.mode() === 'dark' ? 'light' : 'dark');
  }

  setPreference(preference: ThemePreference): void {
    this.preference.set(preference);
    try {
      if (preference === 'system') {
        localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        localStorage.setItem(THEME_STORAGE_KEY, preference);
      }
    } catch {
      // Storage may be unavailable (private mode) — the choice still applies for this page.
    }
    this.apply();
  }

  private apply(): void {
    const preference = this.preference();
    const root = document.documentElement;
    if (preference === 'system') {
      root.removeAttribute('data-theme');
      this.mode.set(this.mediaQuery?.matches ? 'light' : 'dark');
    } else {
      root.setAttribute('data-theme', preference);
      this.mode.set(preference);
    }
  }

  private readStoredPreference(): ThemePreference {
    try {
      const stored = localStorage.getItem(THEME_STORAGE_KEY);
      return stored === 'light' || stored === 'dark' ? stored : 'system';
    } catch {
      return 'system';
    }
  }
}
