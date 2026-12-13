import { ChangeDetectionStrategy, Component, ElementRef, inject, viewChildren } from '@angular/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { IconDefinition } from '@fortawesome/fontawesome-svg-core';
import { faCircleHalfStroke, faMoon, faSun } from '@fortawesome/free-solid-svg-icons';
import { TranslatePipe } from '@ngx-translate/core';
import { ThemePreference, ThemeService } from '../../../core/services/theme.service';

interface ThemeOption {
  value: ThemePreference;
  labelKey: string;
  icon: IconDefinition;
}

/**
 * Three-way theme switch of the sign-in card: system | light | dark (AB#8542, Freya's change 6 on
 * AB#8542). A radio group per WAI-ARIA: `role="radio"` + `aria-checked` on every option, one tab stop
 * (the checked option), arrow keys move and select. The choice is persisted by {@link ThemeService};
 * "system" follows `prefers-color-scheme`, and without a stored choice and without an OS preference
 * the page stays dark.
 */
@Component({
  selector: 'app-theme-toggle',
  standalone: true,
  imports: [FontAwesomeModule, TranslatePipe],
  template: `
    <div class="theme-switch" role="radiogroup" [attr.aria-label]="'COMMON.THEME' | translate">
      @for (option of options; track option.value; let i = $index) {
        <button
          #optionButton
          type="button"
          role="radio"
          class="theme-switch__option"
          [class.theme-switch__option--checked]="theme.preference() === option.value"
          [attr.aria-checked]="theme.preference() === option.value"
          [attr.tabindex]="theme.preference() === option.value ? 0 : -1"
          [attr.aria-label]="option.labelKey | translate"
          [attr.title]="option.labelKey | translate"
          [attr.data-value]="option.value"
          (click)="select(option.value)"
          (keydown)="onKeydown($event, i)">
          <fa-icon [icon]="option.icon" aria-hidden="true"></fa-icon>
        </button>
      }
    </div>
  `,
  styles: [`
    .theme-switch {
      display: inline-flex;
      border: 1px solid var(--theme-border-default);
      border-radius: var(--theme-radius-sm);
      overflow: hidden;
    }

    .theme-switch__option {
      display: inline-grid;
      place-items: center;
      width: 26px;
      height: 24px;
      padding: 0;
      border: 0;
      background: transparent;
      color: var(--theme-text-secondary);
      font-size: 12px;
      cursor: pointer;
      transition: color var(--theme-motion-fast) var(--theme-motion-easing),
        background var(--theme-motion-fast) var(--theme-motion-easing);
    }

    .theme-switch__option:hover {
      color: var(--theme-text-primary);
    }

    .theme-switch__option--checked {
      background: var(--theme-accent-subtle);
      color: var(--theme-text-accent);
    }

    .theme-switch__option:focus-visible {
      outline: 2px solid var(--theme-accent);
      outline-offset: -2px;
    }
  `],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ThemeToggleComponent {
  protected readonly theme = inject(ThemeService);
  private readonly buttons = viewChildren<ElementRef<HTMLButtonElement>>('optionButton');

  protected readonly options: ThemeOption[] = [
    { value: 'system', labelKey: 'COMMON.THEME_SYSTEM', icon: faCircleHalfStroke },
    { value: 'light', labelKey: 'COMMON.THEME_LIGHT', icon: faSun },
    { value: 'dark', labelKey: 'COMMON.THEME_DARK', icon: faMoon }
  ];

  select(value: ThemePreference): void {
    this.theme.setPreference(value);
  }

  onKeydown(event: KeyboardEvent, index: number): void {
    let next: number;
    switch (event.key) {
      case 'ArrowRight':
      case 'ArrowDown':
        next = (index + 1) % this.options.length;
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
        next = (index - 1 + this.options.length) % this.options.length;
        break;
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = this.options.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    this.select(this.options[next].value);
    this.buttons()[next]?.nativeElement.focus();
  }
}
