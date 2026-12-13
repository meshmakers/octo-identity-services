import { Component, OnInit, inject, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink, ActivatedRoute } from '@angular/router';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { faCircleCheck, faCircleXmark } from '@fortawesome/free-solid-svg-icons';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { HttpErrorResponse } from '@angular/common/http';
import {
  httpErrorMessage,
  RESET_PASSWORD_MESSAGES,
  serverMessageKey,
  serverMessageText,
  TOO_MANY_ATTEMPTS_KEY
} from '../../core/utils/server-message';

@Component({
  selector: 'app-reset-password',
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
    <app-auth-card [title]="titleKey | translate">
      @if (loading) {
        <div class="auth-loading" role="status">
          <span class="auth-spinner" aria-hidden="true"></span>
          <span>{{ 'RESET_PASSWORD.VALIDATING' | translate }}</span>
        </div>
      }

      @if (!loading && !tokenValid && !success) {
        <div class="auth-state" data-state="invalid-link">
          <div class="auth-state__icon">
            <fa-icon [icon]="icons.invalid" aria-hidden="true"></fa-icon>
          </div>
          <p class="auth-state__message" role="alert">{{ 'RESET_PASSWORD.INVALID_LINK_TEXT' | translate }}</p>
        </div>
        <a class="auth-btn auth-btn--primary" [routerLink]="['/', tenantId, 'forgot-password']">{{ 'RESET_PASSWORD.REQUEST_NEW_LINK' | translate }}</a>
        <div class="auth-links">
          <a [routerLink]="['/', tenantId, 'login']">{{ 'COMMON.BACK_TO_LOGIN' | translate }}</a>
        </div>
      }

      @if (success) {
        <div class="auth-state" data-state="reset-done">
          <div class="auth-state__icon">
            <fa-icon [icon]="icons.done" aria-hidden="true"></fa-icon>
          </div>
          <p class="auth-state__message" role="status">{{ 'RESET_PASSWORD.SUCCESS_TEXT' | translate }}</p>
        </div>
        <a class="auth-btn auth-btn--primary" [routerLink]="['/', tenantId, 'login']">{{ 'COMMON.SIGN_IN' | translate }}</a>
      }

      @if (!loading && tokenValid && !success) {
        <form (ngSubmit)="onSubmit()" novalidate>
          @if (errorMessage || errors?.length) {
            <div class="auth-alert auth-alert--error" role="alert" id="reset-error">
              @if (errorMessage) { <span>{{ errorMessage }}</span> }
              @if (linkExpired) {
                <span> <a [routerLink]="['/', tenantId, 'forgot-password']">{{ 'RESET_PASSWORD.REQUEST_NEW_LINK' | translate }}</a></span>
              }
              @if (errors?.length) {
                <span>{{ 'RESET_PASSWORD.PASSWORD_RULES' | translate }}</span>
                <ul>
                  @for (error of errors; track $index) {
                    <li>{{ error }}</li>
                  }
                </ul>
              }
            </div>
          }

          <div class="auth-field">
            <label for="newPassword">{{ 'RESET_PASSWORD.NEW_PASSWORD' | translate }}</label>
            <input
              class="auth-input"
              type="password"
              id="newPassword"
              name="newPassword"
              [(ngModel)]="newPassword"
              [disabled]="submitting"
              required
              autocomplete="new-password"
              [attr.aria-describedby]="errorMessage || errors?.length ? 'reset-error' : null"
              [placeholder]="'RESET_PASSWORD.NEW_PASSWORD_PLACEHOLDER' | translate" />
          </div>

          <div class="auth-field">
            <label for="confirmPassword">{{ 'RESET_PASSWORD.CONFIRM_PASSWORD' | translate }}</label>
            <input
              class="auth-input"
              type="password"
              id="confirmPassword"
              name="confirmPassword"
              [(ngModel)]="confirmPassword"
              [disabled]="submitting"
              required
              autocomplete="new-password"
              [attr.aria-invalid]="passwordMismatch"
              [attr.aria-describedby]="passwordMismatch ? 'reset-mismatch' : null"
              [placeholder]="'RESET_PASSWORD.CONFIRM_PASSWORD_PLACEHOLDER' | translate" />
            @if (passwordMismatch) {
              <span class="auth-field__error" id="reset-mismatch" role="alert">{{ 'COMMON.PASSWORDS_MISMATCH' | translate }}</span>
            }
          </div>

          <button
            type="submit"
            class="auth-btn auth-btn--primary"
            [attr.aria-busy]="submitting"
            [disabled]="submitting || !newPassword || !confirmPassword">
            @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
            {{ (submitting ? 'RESET_PASSWORD.SUBMITTING' : 'RESET_PASSWORD.SUBMIT') | translate }}
          </button>
        </form>
      }
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styles: [':host { display: block; }']
})
export class ResetPasswordComponent implements OnInit {
  private router = inject(Router);
  private route = inject(ActivatedRoute);
  private authApi = inject(AuthApiService);
  private translate = inject(TranslateService);

  protected readonly icons = { invalid: faCircleXmark, done: faCircleCheck };

  email = '';
  token = '';
  newPassword = '';
  confirmPassword = '';

  loading = true;
  tokenValid = false;
  submitting = false;
  success = false;
  errorMessage?: string;
  errors?: string[];
  tenantId = 'System';

  /** Set when the server refused the token on submit: the alert then offers "Request new link". */
  linkExpired = false;

  /** Card title per state: invalid link, done, or the form. */
  get titleKey(): string {
    if (this.success) {
      return 'RESET_PASSWORD.SUCCESS_TITLE';
    }
    if (!this.loading && !this.tokenValid) {
      return 'RESET_PASSWORD.INVALID_LINK_TITLE';
    }
    return 'RESET_PASSWORD.SUBTITLE';
  }

  get passwordMismatch(): boolean {
    return this.confirmPassword.length > 0 && this.newPassword !== this.confirmPassword;
  }

  ngOnInit(): void {
    this.tenantId = this.route.snapshot.params['tenantId'] || 'System';
    this.email = this.route.snapshot.queryParams['email'] || '';
    this.token = this.route.snapshot.queryParams['token'] || '';

    if (!this.email || !this.token) {
      this.loading = false;
      this.tokenValid = false;
      return;
    }

    // Validate the token
    this.authApi.validateResetToken(this.email, this.token).subscribe({
      next: (result) => {
        this.loading = false;
        this.tokenValid = result.isValid;
      },
      error: () => {
        this.loading = false;
        this.tokenValid = false;
      }
    });
  }

  onSubmit(): void {
    if (!this.newPassword || !this.confirmPassword) {
      this.errorMessage = this.translate.instant('RESET_PASSWORD.ERROR_FILL_ALL');
      return;
    }

    if (this.newPassword !== this.confirmPassword) {
      this.errorMessage = this.translate.instant('COMMON.PASSWORDS_MISMATCH');
      return;
    }

    this.submitting = true;
    this.errorMessage = undefined;
    this.errors = undefined;
    this.linkExpired = false;

    this.authApi.resetPassword({
      email: this.email,
      token: this.token,
      newPassword: this.newPassword,
      confirmPassword: this.confirmPassword
    }).subscribe({
      next: (result) => {
        this.submitting = false;
        if (result.success) {
          this.success = true;
        } else {
          this.showError(result.errorMessage, result.errors, false);
        }
      },
      error: (error: unknown) => {
        this.submitting = false;
        const body = (error as { error?: { errors?: string[] } } | null)?.error;
        const rateLimited = error instanceof HttpErrorResponse && error.status === 429;
        this.showError(httpErrorMessage(error), body?.errors, rateLimited);
      }
    });
  }

  /**
   * Shows a refused reset inline (AB#8543): a known server sentence becomes a translated text (an
   * expired token adds "Request new link"), an unknown one is shown as the server sends it, and the
   * password-rule errors are listed under a translated heading (ASP.NET Identity's own words).
   */
  private showError(message: string | undefined, errors: string[] | undefined, rateLimited: boolean): void {
    this.errors = errors?.length ? errors : undefined;
    this.linkExpired = serverMessageKey(message, RESET_PASSWORD_MESSAGES) === 'RESET_PASSWORD.ERROR_LINK_EXPIRED';
    if (rateLimited) {
      this.errorMessage = this.translate.instant(TOO_MANY_ATTEMPTS_KEY);
    } else if (!message && this.errors) {
      // The rule list says it all; a generic sentence on top would only repeat "failed".
      this.errorMessage = undefined;
    } else {
      this.errorMessage = serverMessageText(this.translate, message, RESET_PASSWORD_MESSAGES, 'RESET_PASSWORD.ERROR_GENERIC');
    }
  }
}
