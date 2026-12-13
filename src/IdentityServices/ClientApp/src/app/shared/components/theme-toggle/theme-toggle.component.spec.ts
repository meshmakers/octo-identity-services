import { TestBed } from '@angular/core/testing';
import { provideTranslateService } from '@ngx-translate/core';
import { ThemeToggleComponent } from './theme-toggle.component';
import { THEME_STORAGE_KEY, ThemeService } from '../../../core/services/theme.service';

/**
 * AB#8542 (Freya's change 6): the theme switch is a radio group system | light | dark with
 * role="radio", aria-checked, one tab stop and arrow-key navigation; the choice is persisted.
 */
describe('ThemeToggleComponent (AB#8542)', () => {
  let store: Map<string, string>;

  beforeEach(() => {
    store = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (key: string) => store.get(key) ?? null,
        setItem: (key: string, value: string) => void store.set(key, String(value)),
        removeItem: (key: string) => void store.delete(key),
        clear: () => store.clear()
      },
      configurable: true,
      writable: true
    });
    document.documentElement.removeAttribute('data-theme');
    window.matchMedia = ((query: string) => ({
      matches: false,
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined
    })) as unknown as typeof window.matchMedia;
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({ imports: [ThemeToggleComponent], providers: [provideTranslateService()] });
  });

  function render() {
    const fixture = TestBed.createComponent(ThemeToggleComponent);
    fixture.detectChanges();
    const radios = () => Array.from(fixture.nativeElement.querySelectorAll('[role="radio"]')) as HTMLButtonElement[];
    return { fixture, radios };
  }

  it('renders a radio group with system, light and dark', () => {
    const { fixture, radios } = render();
    expect(fixture.nativeElement.querySelector('[role="radiogroup"]')).not.toBeNull();
    expect(radios().map(r => r.dataset['value'])).toEqual(['system', 'light', 'dark']);
  });

  it('checks system without a stored choice and keeps the page dark', () => {
    const { radios } = render();
    expect(radios().map(r => r.getAttribute('aria-checked'))).toEqual(['true', 'false', 'false']);
    expect(radios().map(r => r.getAttribute('tabindex'))).toEqual(['0', '-1', '-1']);
    expect(TestBed.inject(ThemeService).mode()).toBe('dark');
  });

  it('selects and persists a mode on click', () => {
    const { fixture, radios } = render();
    radios()[1].click();
    fixture.detectChanges();
    expect(store.get(THEME_STORAGE_KEY)).toBe('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(radios()[1].getAttribute('aria-checked')).toBe('true');
    expect(radios()[1].getAttribute('tabindex')).toBe('0');
  });

  it('moves the selection with the arrow keys and wraps around', () => {
    const { fixture, radios } = render();
    radios()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(TestBed.inject(ThemeService).preference()).toBe('light');
    radios()[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(TestBed.inject(ThemeService).preference()).toBe('dark');
    radios()[2].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(TestBed.inject(ThemeService).preference()).toBe('system');
    expect(store.has(THEME_STORAGE_KEY)).toBe(false);
    radios()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(TestBed.inject(ThemeService).preference()).toBe('dark');
    expect(document.activeElement).toBe(radios()[2]);
  });
});
