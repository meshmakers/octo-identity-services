import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { AsyncPipe } from '@angular/common';
import { map } from 'rxjs';
import { TranslatePipe } from '@ngx-translate/core';
import { VERSION } from '../../../../environments/currentVersion';
import { defaultOemConfig } from '../../../core/models/oem.models';
import { OemService } from '../../../core/services/oem.service';
import { AppLanguage, LanguageService } from '../../../core/services/language.service';
import { ThemeToggleComponent } from '../theme-toggle/theme-toggle.component';

/**
 * The flat Deep Sea sign-in card (AB#8542, ui-concept-ai-os.md §6; wireframe
 * docs/wireframes/identity-sign-in-wireframe.html). Head: Octo mark. Body: the title and the page
 * content. Foot: version, the EN/DE language switch and the system | light | dark theme switch.
 *
 * The language switch sits in the foot, after the page content, so DOM order = visual order and the
 * keyboard reaches the form first (username ... links, then language and theme; AB#8542).
 *
 * Every sign-in surface uses it (login, tenant discovery, 2FA, LDAP, forgot/reset password, logout,
 * logged-out, error). Shared form primitives (`auth-field`, `auth-btn`, `auth-alert`, ...) live in
 * styles/_auth.scss.
 *
 * The default Octo mark is drawn as a CSS mask filled with `--theme-text-accent`, so it keeps its
 * contrast in both modes (the SVG itself has a fixed fill). An OEM logo is shown as it is.
 */
@Component({
  selector: 'app-auth-card',
  standalone: true,
  imports: [AsyncPipe, TranslatePipe, ThemeToggleComponent],
  template: `
    <main class="auth-page">
      <section class="auth-card" [attr.aria-labelledby]="title() ? 'auth-card-title' : null">
        <header class="auth-card__head">
          @if (logo$ | async; as logo) {
            @if (logo.isDefault) {
              <span class="auth-card__mark" role="img" [attr.aria-label]="logo.appName"></span>
            } @else {
              <img class="auth-card__logo" [src]="logo.url" [alt]="logo.appName" />
            }
          }
        </header>

        <div class="auth-card__body">
          @if (title()) {
            <h1 id="auth-card-title" class="auth-card__title">{{ title() }}</h1>
          }
          <ng-content></ng-content>
        </div>

        <footer class="auth-card__foot">
          <span class="auth-card__version">v{{ version }}</span>
          <div class="auth-card__controls">
            <div class="auth-card__lang" role="group" [attr.aria-label]="'HEADER.LANGUAGE' | translate">
              @for (lang of languages; track lang) {
                <button
                  type="button"
                  class="auth-card__lang-option"
                  [class.auth-card__lang-option--active]="languageService.currentLanguage() === lang"
                  [attr.aria-pressed]="languageService.currentLanguage() === lang"
                  [attr.lang]="lang"
                  (click)="selectLanguage(lang)">
                  {{ lang.toUpperCase() }}
                </button>
              }
            </div>
            <app-theme-toggle></app-theme-toggle>
          </div>
        </footer>
      </section>
    </main>
  `,
  styles: [`
    :host {
      display: block;
    }

    .auth-page {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: var(--theme-space-8) var(--theme-space-4);
      background: var(--theme-bg-app);
    }

    .auth-card {
      width: 100%;
      max-width: 400px;
      background: var(--theme-bg-surface);
      color: var(--theme-text-primary);
      border: 1px solid var(--theme-border-default);
      border-radius: var(--theme-radius-md);
      box-shadow: var(--theme-shadow-panel);
    }

    .auth-card__head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: var(--theme-space-3);
      padding: var(--theme-space-5) var(--theme-space-6) 0;
    }

    .auth-card__mark {
      display: block;
      height: 22px;
      aspect-ratio: 494.95 / 96.38;
      background: var(--theme-text-accent);
      -webkit-mask: url('/assets/images/logo.svg') no-repeat left center / contain;
      mask: url('/assets/images/logo.svg') no-repeat left center / contain;
    }

    .auth-card__logo {
      display: block;
      height: 22px;
      width: auto;
      max-width: 60%;
    }

    .auth-card__controls {
      display: inline-flex;
      align-items: center;
      gap: var(--theme-space-2);
    }

    .auth-card__lang {
      display: inline-flex;
      border: 1px solid var(--theme-border-default);
      border-radius: var(--theme-radius-sm);
      overflow: hidden;
    }

    .auth-card__lang-option {
      padding: 3px 7px;
      border: 0;
      background: transparent;
      color: var(--theme-text-secondary);
      font: 500 11px/16px var(--theme-font-ui);
      cursor: pointer;
    }

    .auth-card__lang-option:hover {
      color: var(--theme-text-primary);
    }

    /* Selected segment = solid accent with its paired text token, as the octo-ui segmented toggle does.
       Accent text on the subtle accent tint reaches only 4.33:1 in light mode (ui-concept §6.2: >= 4.5:1). */
    .auth-card__lang-option--active,
    .auth-card__lang-option--active:hover {
      background: var(--theme-accent);
      color: var(--theme-text-on-accent);
    }

    .auth-card__lang-option:focus-visible {
      outline: 2px solid var(--theme-accent);
      outline-offset: -2px;
    }

    /* The accent ring would vanish on the accent background: draw it in the text colour instead. */
    .auth-card__lang-option--active:focus-visible {
      outline-color: var(--theme-text-on-accent);
    }

    .auth-card__body {
      padding: var(--theme-space-4) var(--theme-space-6) var(--theme-space-6);
    }

    .auth-card__title {
      margin: 0 0 var(--theme-space-4);
      font: 600 20px/28px var(--theme-font-display);
      color: var(--theme-text-primary);
      overflow-wrap: anywhere;
    }

    .auth-card__foot {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: var(--theme-space-2) var(--theme-space-6) var(--theme-space-3);
      border-top: 1px solid var(--theme-border-subtle);
      font: 11px/16px var(--theme-font-mono);
      color: var(--theme-text-muted);
    }

    @media (max-width: 400px) {
      .auth-page {
        padding: var(--theme-space-6) var(--theme-space-2);
        align-items: flex-start;
      }

      .auth-card__head,
      .auth-card__body,
      .auth-card__foot {
        padding-left: var(--theme-space-4);
        padding-right: var(--theme-space-4);
      }
    }
  `],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AuthCardComponent {
  /** The card title (already translated), rendered as the page's h1. */
  readonly title = input<string>();

  protected readonly languageService = inject(LanguageService);
  private readonly oemService = inject(OemService);

  protected readonly languages = LanguageService.supportedLanguages;
  protected readonly version = VERSION.version;

  protected readonly logo$ = this.oemService.config.pipe(
    map(config => {
      const url = config.logoUrl || defaultOemConfig.logoUrl;
      return {
        url,
        isDefault: url === defaultOemConfig.logoUrl,
        appName: config.appName || defaultOemConfig.appName || 'OctoMesh'
      };
    })
  );

  selectLanguage(language: AppLanguage): void {
    void this.languageService.setLanguage(language);
  }
}
