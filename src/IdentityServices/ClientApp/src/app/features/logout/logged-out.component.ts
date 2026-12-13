import { Component, inject, OnInit, ChangeDetectionStrategy } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { TranslatePipe } from '@ngx-translate/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { faCircleCheck } from '@fortawesome/free-solid-svg-icons';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';

/**
 * Logged-out page on the Deep Sea sign-in card (AB#8544). The way back is the primary action: to
 * the application when the logout carried a post-logout return address, otherwise to sign-in.
 * Reading `returnUri` is unchanged.
 */
@Component({
  selector: 'app-logged-out',
  standalone: true,
  imports: [TranslatePipe, FontAwesomeModule, AuthCardComponent],
  template: `
    <app-auth-card [title]="'LOGGED_OUT.TITLE' | translate">
      <div class="auth-state">
        <div class="auth-state__icon logged-out__icon">
          <fa-icon [icon]="icons.done" aria-hidden="true"></fa-icon>
        </div>
        <p class="auth-state__message" role="status">{{ 'LOGGED_OUT.MESSAGE' | translate }}</p>
      </div>

      @if (returnUri) {
        <a class="auth-btn auth-btn--primary" data-testid="logged-out-return" [href]="returnUri">
          {{ 'LOGGED_OUT.RETURN_TO_APP' | translate }}
        </a>
        <div class="auth-links">
          <a data-testid="logged-out-sign-in" [href]="signInUrl">{{ 'LOGGED_OUT.SIGN_IN_AGAIN' | translate }}</a>
        </div>
      } @else {
        <a class="auth-btn auth-btn--primary" data-testid="logged-out-sign-in" [href]="signInUrl">
          {{ 'LOGGED_OUT.SIGN_IN_AGAIN' | translate }}
        </a>
      }
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './logged-out.component.scss'
})
export class LoggedOutComponent implements OnInit {
  private route = inject(ActivatedRoute);

  protected readonly icons = { done: faCircleCheck };

  returnUri: string | null = null;

  ngOnInit(): void {
    this.returnUri = this.route.snapshot.queryParams['returnUri'] || null;
  }

  get tenantId(): string {
    return this.route.snapshot.params['tenantId'] || 'System';
  }

  get signInUrl(): string {
    return '/' + this.tenantId + '/login';
  }
}
