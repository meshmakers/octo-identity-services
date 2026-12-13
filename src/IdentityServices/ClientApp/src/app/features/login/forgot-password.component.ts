import { Component, inject, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink, ActivatedRoute } from '@angular/router';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { faEnvelopeCircleCheck } from '@fortawesome/free-solid-svg-icons';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { FORGOT_PASSWORD_MESSAGES, httpErrorText } from '../../core/utils/server-message';

@Component({
  selector: 'app-forgot-password',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    RouterLink,
    TranslatePipe,
    FontAwesomeModule,
    AuthCardComponent
  ],
  template: `
    <app-auth-card [title]="(submitted ? 'FORGOT_PASSWORD.CHECK_EMAIL_TITLE' : 'FORGOT_PASSWORD.SUBTITLE') | translate">
      @if (submitted) {
        <!-- The same confirmation whether or not the address exists (unchanged behaviour). -->
        <div class="auth-state" data-state="link-sent">
          <div class="auth-state__icon">
            <fa-icon [icon]="icons.sent" aria-hidden="true"></fa-icon>
          </div>
          <p class="auth-state__message" role="status">{{ 'FORGOT_PASSWORD.CHECK_EMAIL_TEXT' | translate: { email: email } }}</p>
        </div>
        <a class="auth-btn auth-btn--primary" [routerLink]="['/', tenantId, 'login']">{{ 'COMMON.BACK_TO_LOGIN' | translate }}</a>
      } @else {
        <form (ngSubmit)="onSubmit()" novalidate>
          <p class="auth-intro">{{ 'FORGOT_PASSWORD.DESCRIPTION' | translate }}</p>

          @if (errorMessage) {
            <div class="auth-alert auth-alert--error" role="alert" id="forgot-error">{{ errorMessage }}</div>
          }

          <div class="auth-field">
            <label for="email">{{ 'FORGOT_PASSWORD.EMAIL_LABEL' | translate }}</label>
            <input
              class="auth-input"
              type="email"
              id="email"
              name="email"
              [(ngModel)]="email"
              [disabled]="submitting"
              required
              autocomplete="email"
              [attr.aria-describedby]="errorMessage ? 'forgot-error' : null"
              [placeholder]="'FORGOT_PASSWORD.EMAIL_PLACEHOLDER' | translate" />
          </div>

          <button type="submit" class="auth-btn auth-btn--primary" [attr.aria-busy]="submitting" [disabled]="submitting || !email">
            @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
            {{ (submitting ? 'COMMON.SENDING' : 'FORGOT_PASSWORD.SEND_LINK') | translate }}
          </button>

          <div class="auth-links">
            <a [routerLink]="['/', tenantId, 'login']">{{ 'COMMON.BACK_TO_LOGIN' | translate }}</a>
          </div>
        </form>
      }
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styles: [':host { display: block; }']
})
export class ForgotPasswordComponent {
  private router = inject(Router);
  private route = inject(ActivatedRoute);
  private authApi = inject(AuthApiService);
  private translate = inject(TranslateService);

  protected readonly icons = { sent: faEnvelopeCircleCheck };

  email = '';
  submitting = false;
  submitted = false;
  errorMessage?: string;
  tenantId = 'System';

  constructor() {
    this.tenantId = this.route.snapshot.params['tenantId'] || 'System';
  }

  onSubmit(): void {
    if (!this.email) {
      this.errorMessage = this.translate.instant('FORGOT_PASSWORD.ERROR_ENTER_EMAIL');
      return;
    }

    this.submitting = true;
    this.errorMessage = undefined;

    this.authApi.forgotPassword({ email: this.email }).subscribe({
      next: () => {
        this.submitting = false;
        this.submitted = true;
      },
      error: (error) => {
        this.submitting = false;
        this.errorMessage = httpErrorText(this.translate, error, FORGOT_PASSWORD_MESSAGES, 'FORGOT_PASSWORD.ERROR_GENERIC');
      }
    });
  }
}
