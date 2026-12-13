import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { faMoon, faSun } from '@fortawesome/free-solid-svg-icons';
import { TranslatePipe } from '@ngx-translate/core';
import { ThemeService } from '../../../core/services/theme.service';

/**
 * Light/dark switch of the sign-in card (AB#8540). Shows the mode it switches TO and
 * persists the choice through {@link ThemeService}.
 */
@Component({
  selector: 'app-theme-toggle',
  standalone: true,
  imports: [FontAwesomeModule, TranslatePipe],
  template: `
    <button
      type="button"
      class="theme-toggle"
      (click)="theme.toggle()"
      [attr.aria-label]="(theme.mode() === 'dark' ? 'COMMON.THEME_SWITCH_TO_LIGHT' : 'COMMON.THEME_SWITCH_TO_DARK') | translate"
      [attr.title]="(theme.mode() === 'dark' ? 'COMMON.THEME_SWITCH_TO_LIGHT' : 'COMMON.THEME_SWITCH_TO_DARK') | translate"
      [attr.data-mode]="theme.mode()">
      <fa-icon [icon]="theme.mode() === 'dark' ? sun : moon" aria-hidden="true"></fa-icon>
    </button>
  `,
  styles: [`
    .theme-toggle {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 28px;
      height: 28px;
      padding: 0;
      border: 1px solid var(--theme-border-default);
      border-radius: var(--theme-radius-sm);
      background: transparent;
      color: var(--theme-text-secondary);
      cursor: pointer;
      transition: color var(--theme-motion-fast) var(--theme-motion-easing),
        border-color var(--theme-motion-fast) var(--theme-motion-easing);
    }

    .theme-toggle:hover {
      color: var(--theme-text-primary);
      border-color: var(--theme-border-strong);
    }

    .theme-toggle:focus-visible {
      outline: none;
      box-shadow: var(--theme-focus-ring);
    }
  `],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ThemeToggleComponent {
  protected readonly theme = inject(ThemeService);
  protected readonly sun = faSun;
  protected readonly moon = faMoon;
}
