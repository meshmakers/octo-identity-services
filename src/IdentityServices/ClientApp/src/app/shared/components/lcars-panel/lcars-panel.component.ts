import { Component, Input, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { VERSION } from '../../../../environments/currentVersion';
import { ThemeToggleComponent } from '../theme-toggle/theme-toggle.component';

@Component({
  selector: 'app-lcars-panel',
  standalone: true,
  imports: [CommonModule, ThemeToggleComponent],
  template: `
    <div class="lcars-panel" [class.lcars-panel--error]="variant === 'error'">
      <div class="lcars-panel__header"></div>
      <div class="lcars-panel__content">
        <ng-content></ng-content>
      </div>
      <div class="lcars-panel__footer">
        <span class="version-label">v{{ version }}</span>
        <app-theme-toggle></app-theme-toggle>
      </div>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './lcars-panel.component.scss'
})
export class LcarsPanelComponent {
  @Input() variant: 'default' | 'error' | 'success' = 'default';
  protected readonly version = VERSION.version;
}
