import { TestBed } from '@angular/core/testing';
import { THEME_STORAGE_KEY, ThemeService } from './theme.service';

/**
 * AB#8540: dark by default, the OS preference decides without a stored choice, an explicit choice
 * sets data-theme on <html> and survives a reload (index.html reads the same storage key).
 */
describe('ThemeService (AB#8540)', () => {
  const root = document.documentElement;
  let prefersLight = false;
  let originalMatchMedia: typeof window.matchMedia;
  let store: Map<string, string>;
  const fakeStorage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, String(value)),
    removeItem: (key: string) => void store.delete(key),
    clear: () => store.clear()
  };

  function createService(): ThemeService {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({});
    return TestBed.inject(ThemeService);
  }

  beforeEach(() => {
    // The test environment has no usable localStorage: an in-memory one per test.
    store = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', { value: fakeStorage, configurable: true, writable: true });
    root.removeAttribute('data-theme');
    prefersLight = false;
    originalMatchMedia = window.matchMedia;
    window.matchMedia = ((query: string) => ({
      matches: query === '(prefers-color-scheme: light)' && prefersLight,
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined
    })) as unknown as typeof window.matchMedia;
  });

  afterEach(() => {
    window.matchMedia = originalMatchMedia;
    root.removeAttribute('data-theme');
  });

  it('is dark with no stored choice and no light preference, without forcing data-theme', () => {
    const service = createService();
    expect(service.preference()).toBe('system');
    expect(service.mode()).toBe('dark');
    expect(root.hasAttribute('data-theme')).toBe(false);
  });

  it('follows an OS light preference when nothing is stored', () => {
    prefersLight = true;
    const service = createService();
    expect(service.mode()).toBe('light');
    expect(root.hasAttribute('data-theme')).toBe(false);
  });

  it('toggles, writes data-theme and persists the choice', () => {
    const service = createService();
    service.toggle();
    expect(service.mode()).toBe('light');
    expect(root.getAttribute('data-theme')).toBe('light');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');

    service.toggle();
    expect(root.getAttribute('data-theme')).toBe('dark');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
  });

  it('restores a stored choice over the OS preference after a reload', () => {
    prefersLight = true;
    localStorage.setItem(THEME_STORAGE_KEY, 'dark');
    const service = createService();
    expect(service.mode()).toBe('dark');
    expect(root.getAttribute('data-theme')).toBe('dark');
  });

  it('goes back to the OS preference with "system"', () => {
    const service = createService();
    service.setPreference('light');
    service.setPreference('system');
    expect(root.hasAttribute('data-theme')).toBe(false);
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBeNull();
  });
});
