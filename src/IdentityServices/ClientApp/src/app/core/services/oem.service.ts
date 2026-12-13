import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { BehaviorSubject, Observable, of, tap, catchError } from 'rxjs';
import { OemConfig, defaultOemConfig } from '../models/oem.models';

/** Text on a light OEM accent: Deep Sea, as the theme's dark-mode `--theme-text-on-accent`. */
const TEXT_ON_LIGHT_ACCENT = 'var(--deep-sea, #07172b)';
/** Text on a dark OEM accent: white, as the theme's light-mode `--theme-text-on-accent`. */
const TEXT_ON_DARK_ACCENT = '#ffffff';

@Injectable({ providedIn: 'root' })
export class OemService {
  private http = inject(HttpClient);
  private configSubject = new BehaviorSubject<OemConfig>(defaultOemConfig);

  readonly config = this.configSubject.asObservable();

  get currentConfig(): OemConfig {
    return this.configSubject.value;
  }

  loadConfig(): Observable<OemConfig> {
    return this.http.get<OemConfig>('/api/oem/config').pipe(
      tap(config => {
        this.configSubject.next(config);
        this.applyThemeOverrides(config);
        this.updateFavicon(config.faviconUrl);
        this.updateTitle(config.appName);
      }),
      catchError(() => {
        // If API fails, use default config
        return of(defaultOemConfig);
      })
    );
  }

  /**
   * Maps the OEM colours onto the Deep Sea accent tokens (AB#8540). They are written inline on
   * `<html>`, so they win over the theme's dark and light defaults in both modes.
   * primaryColor → `--theme-accent` and its companions; accentColor → `--theme-accent-2`.
   * Only hex colours (#rgb / #rrggbb) are accepted; anything else is ignored and the theme default stays.
   */
  private applyThemeOverrides(config: OemConfig): void {
    for (const [token, value] of Object.entries(OemService.accentTokens(config))) {
      document.documentElement.style.setProperty(token, value);
    }
  }

  /** The CSS custom properties an OEM configuration writes (pure; covered by oem.service.spec.ts). */
  static accentTokens(config: Pick<OemConfig, 'primaryColor' | 'accentColor'>): Record<string, string> {
    const tokens: Record<string, string> = {};

    const primary = OemService.normalizeHex(config.primaryColor);
    if (primary) {
      tokens['--theme-accent'] = primary;
      // Hover moves towards the text colour: lighter in dark mode, darker in light mode.
      tokens['--theme-accent-hover'] = `color-mix(in srgb, ${primary} 85%, var(--theme-text-primary))`;
      tokens['--theme-accent-subtle'] = `color-mix(in srgb, ${primary} 12%, transparent)`;
      tokens['--theme-text-accent'] = primary;
      tokens['--theme-focus-ring'] = `0 0 0 2px var(--theme-bg-app), 0 0 0 4px ${primary}`;
      tokens['--theme-text-on-accent'] =
        OemService.relativeLuminance(primary) > 0.4 ? TEXT_ON_LIGHT_ACCENT : TEXT_ON_DARK_ACCENT;
    }

    const accent = OemService.normalizeHex(config.accentColor);
    if (accent) {
      tokens['--theme-accent-2'] = accent;
    }

    return tokens;
  }

  /** `#abc` / `#aabbcc` (case-insensitive, `#` optional) → `#aabbcc`; anything else → null. */
  static normalizeHex(value: string | null | undefined): string | null {
    const match = /^#?([a-f\d]{3}|[a-f\d]{6})$/i.exec((value ?? '').trim());
    if (!match) {
      return null;
    }
    const hex = match[1].length === 3 ? match[1].replace(/(.)/g, '$1$1') : match[1];
    return `#${hex.toLowerCase()}`;
  }

  /** WCAG relative luminance (0 = black, 1 = white) of a normalized `#rrggbb` colour. */
  static relativeLuminance(hex: string): number {
    const channel = (offset: number) => {
      const c = parseInt(hex.substring(offset, offset + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  }

  private updateFavicon(url?: string): void {
    if (!url) return;

    const existingLink = document.querySelector("link[rel*='icon']") as HTMLLinkElement;
    if (existingLink) {
      existingLink.href = url;
    } else {
      const link = document.createElement('link');
      link.rel = 'icon';
      link.href = url;
      document.head.appendChild(link);
    }
  }

  private updateTitle(appName: string): void {
    document.title = appName;
  }
}
