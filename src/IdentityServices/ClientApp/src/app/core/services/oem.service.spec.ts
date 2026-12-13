import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { OemService } from './oem.service';

/**
 * AB#8540: the OEM colours fill the Deep Sea accent tokens instead of the retired LCARS variables
 * (--octo-mint / --neo-cyan). Favicon and title keep working.
 */
describe('OemService Deep Sea accent mapping (AB#8540)', () => {
  const root = document.documentElement;

  afterEach(() => {
    root.removeAttribute('style');
  });

  it('maps primaryColor onto --theme-accent and its companions', () => {
    const tokens = OemService.accentTokens({ primaryColor: '#E30613' });

    expect(tokens['--theme-accent']).toBe('#e30613');
    expect(tokens['--theme-text-accent']).toBe('#e30613');
    expect(tokens['--theme-accent-hover']).toBe('color-mix(in srgb, #e30613 85%, var(--theme-text-primary))');
    expect(tokens['--theme-accent-subtle']).toBe('color-mix(in srgb, #e30613 12%, transparent)');
    expect(tokens['--theme-focus-ring']).toBe('0 0 0 2px var(--theme-bg-app), 0 0 0 4px #e30613');
    expect(tokens['--theme-accent-2']).toBeUndefined();
  });

  it('maps accentColor onto --theme-accent-2', () => {
    expect(OemService.accentTokens({ accentColor: '#0af' })).toEqual({ '--theme-accent-2': '#00aaff' });
  });

  it('picks the text colour on the accent by luminance', () => {
    expect(OemService.accentTokens({ primaryColor: '#ffe600' })['--theme-text-on-accent']).toBe('var(--deep-sea, #07172b)');
    expect(OemService.accentTokens({ primaryColor: '#1a237e' })['--theme-text-on-accent']).toBe('#ffffff');
  });

  it('ignores values that are not hex colours', () => {
    expect(OemService.accentTokens({ primaryColor: 'red; background: url(x)', accentColor: '' })).toEqual({});
    expect(OemService.accentTokens({})).toEqual({});
  });

  it('writes the tokens, favicon and title on load and never the LCARS variables', () => {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    const service = TestBed.inject(OemService);
    const http = TestBed.inject(HttpTestingController);

    service.loadConfig().subscribe();
    http.expectOne('/api/oem/config').flush({
      appName: 'Acme Sign-in',
      faviconUrl: '/acme.ico',
      primaryColor: '#e30613',
      accentColor: '#0055a4',
      hideNavigation: false
    });
    http.verify();

    expect(root.style.getPropertyValue('--theme-accent')).toBe('#e30613');
    expect(root.style.getPropertyValue('--theme-accent-2')).toBe('#0055a4');
    expect(root.style.getPropertyValue('--octo-mint')).toBe('');
    expect(root.style.getPropertyValue('--neo-cyan')).toBe('');
    expect(document.title).toBe('Acme Sign-in');
    expect((document.querySelector("link[rel*='icon']") as HTMLLinkElement).getAttribute('href')).toBe('/acme.ico');
  });
});
