import { Component, OnInit, inject, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { httpErrorText, serverMessageText, TWO_FACTOR_MESSAGES } from '../../core/utils/server-message';

type TwoFactorMethod = 'totp' | 'email' | 'recovery';

@Component({
  selector: 'app-two-factor-login',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, TranslatePipe, AuthCardComponent],
  template: `
    <app-auth-card [title]="'TWO_FACTOR_LOGIN.SUBTITLE' | translate">
      <div class="auth-tabs" role="group" [attr.aria-label]="'TWO_FACTOR_LOGIN.METHOD' | translate">
        @if (canUseTotp) {
          <button type="button" class="auth-tab" [class.auth-tab--active]="activeMethod === 'totp'"
            [attr.aria-pressed]="activeMethod === 'totp'" (click)="setMethod('totp')">
            {{ 'TWO_FACTOR_LOGIN.TAB_AUTHENTICATOR' | translate }}
          </button>
        }
        @if (canUseEmail) {
          <button type="button" class="auth-tab" [class.auth-tab--active]="activeMethod === 'email'"
            [attr.aria-pressed]="activeMethod === 'email'" (click)="setMethod('email')">
            {{ 'TWO_FACTOR_LOGIN.TAB_EMAIL' | translate }}
          </button>
        }
        <button type="button" class="auth-tab" [class.auth-tab--active]="activeMethod === 'recovery'"
          [attr.aria-pressed]="activeMethod === 'recovery'" (click)="setMethod('recovery')">
          {{ 'TWO_FACTOR_LOGIN.TAB_RECOVERY' | translate }}
        </button>
      </div>

      @if (errorMessage) {
        <div class="auth-alert auth-alert--error" role="alert" id="two-factor-error">{{ errorMessage }}</div>
      }

      @if (activeMethod === 'totp') {
        <form (ngSubmit)="onSubmitTotp()" novalidate>
          <p class="auth-intro">{{ 'TWO_FACTOR_LOGIN.TOTP_DESCRIPTION' | translate }}</p>
          <div class="auth-field">
            <label for="totpCode">{{ 'TWO_FACTOR_LOGIN.CODE_LABEL' | translate }}</label>
            <input class="auth-input auth-input--code" type="text" id="totpCode" name="totpCode"
              [(ngModel)]="totpCode" placeholder="000000" maxlength="6" inputmode="numeric"
              autocomplete="one-time-code" [disabled]="submitting"
              [attr.aria-describedby]="errorMessage ? 'two-factor-error' : null" />
          </div>
          <div class="auth-check">
            <input type="checkbox" id="rememberMachine" name="rememberMachine"
              [(ngModel)]="rememberMachine" [disabled]="submitting" />
            <label for="rememberMachine">{{ 'TWO_FACTOR_LOGIN.REMEMBER_MACHINE' | translate }}</label>
          </div>
          <button type="submit" class="auth-btn auth-btn--primary" [attr.aria-busy]="submitting"
            [disabled]="submitting || totpCode.length < 6">
            @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
            {{ (submitting ? 'COMMON.VERIFYING' : 'COMMON.VERIFY') | translate }}
          </button>
        </form>
      }

      @if (activeMethod === 'email') {
        <form (ngSubmit)="onSubmitEmail()" novalidate>
          <p class="auth-intro">{{ 'TWO_FACTOR_LOGIN.EMAIL_DESCRIPTION' | translate }}</p>
          @if (!emailSent) {
            <button type="button" class="auth-btn auth-btn--primary" [attr.aria-busy]="sendingEmail"
              [disabled]="sendingEmail" (click)="sendEmailCode()">
              @if (sendingEmail) { <span class="auth-spinner" aria-hidden="true"></span> }
              {{ (sendingEmail ? 'COMMON.SENDING' : 'COMMON.SEND_CODE') | translate }}
            </button>
          } @else {
            <div class="auth-alert auth-alert--success" role="status">{{ 'TWO_FACTOR_LOGIN.EMAIL_SENT' | translate }}</div>
            <div class="auth-field">
              <label for="emailCode">{{ 'TWO_FACTOR_LOGIN.EMAIL_CODE_LABEL' | translate }}</label>
              <input class="auth-input auth-input--code" type="text" id="emailCode" name="emailCode"
                [(ngModel)]="emailCode" placeholder="000000" maxlength="6" inputmode="numeric"
                autocomplete="one-time-code" [disabled]="submitting"
                [attr.aria-describedby]="errorMessage ? 'two-factor-error' : null" />
            </div>
            <div class="auth-check">
              <input type="checkbox" id="rememberMachineEmail" name="rememberMachineEmail"
                [(ngModel)]="rememberMachine" [disabled]="submitting" />
              <label for="rememberMachineEmail">{{ 'TWO_FACTOR_LOGIN.REMEMBER_MACHINE' | translate }}</label>
            </div>
            <button type="submit" class="auth-btn auth-btn--primary" [attr.aria-busy]="submitting"
              [disabled]="submitting || emailCode.length < 6">
              @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
              {{ (submitting ? 'COMMON.VERIFYING' : 'COMMON.VERIFY') | translate }}
            </button>
            <button type="button" class="auth-btn auth-btn--secondary" [disabled]="sendingEmail" (click)="sendEmailCode()">
              {{ 'TWO_FACTOR_LOGIN.RESEND_CODE' | translate }}
            </button>
          }
        </form>
      }

      @if (activeMethod === 'recovery') {
        <form (ngSubmit)="onSubmitRecovery()" novalidate>
          <div class="auth-alert auth-alert--warning">{{ 'TWO_FACTOR_LOGIN.RECOVERY_WARNING' | translate }}</div>
          <div class="auth-field">
            <label for="recoveryCode">{{ 'TWO_FACTOR_LOGIN.RECOVERY_CODE_LABEL' | translate }}</label>
            <input class="auth-input auth-input--code" type="text" id="recoveryCode" name="recoveryCode"
              [(ngModel)]="recoveryCode" placeholder="XXXX-XXXX" autocomplete="off" autocapitalize="off"
              spellcheck="false" [disabled]="submitting"
              [attr.aria-describedby]="errorMessage ? 'two-factor-error' : null" />
          </div>
          <button type="submit" class="auth-btn auth-btn--primary" [attr.aria-busy]="submitting"
            [disabled]="submitting || recoveryCode.length < 8">
            @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
            {{ (submitting ? 'COMMON.VERIFYING' : 'TWO_FACTOR_LOGIN.USE_RECOVERY_CODE') | translate }}
          </button>
        </form>
      }

      <div class="auth-links">
        <a [routerLink]="['..', 'login']" [queryParams]="{ ReturnUrl: returnUrl }">{{ 'COMMON.BACK_TO_LOGIN' | translate }}</a>
      </div>
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styles: [':host { display: block; }']
})
export class TwoFactorLoginComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private router = inject(Router);
  private authApi = inject(AuthApiService);
  private translate = inject(TranslateService);

  // State
  submitting = false;
  sendingEmail = false;
  emailSent = false;
  errorMessage?: string;

  // Method selection
  activeMethod: TwoFactorMethod = 'totp';
  canUseTotp = true;
  canUseEmail = false;

  // Form data
  totpCode = '';
  emailCode = '';
  recoveryCode = '';
  rememberMachine = false;

  // Navigation
  returnUrl = '';
  tenantId = 'System';

  ngOnInit(): void {
    this.tenantId = this.route.snapshot.params['tenantId'] || 'System';
    // Support both 'ReturnUrl' (from IdentityServer) and 'returnUrl' (from Angular navigation)
    this.returnUrl = this.route.snapshot.queryParams['ReturnUrl']
                  || this.route.snapshot.queryParams['returnUrl']
                  || '';

    // Get capabilities from query params (set by login redirect)
    this.canUseTotp = this.route.snapshot.queryParams['totp'] !== 'false';
    this.canUseEmail = this.route.snapshot.queryParams['email'] === 'true';

    // Set default method based on capabilities
    if (this.canUseTotp) {
      this.activeMethod = 'totp';
    } else if (this.canUseEmail) {
      this.activeMethod = 'email';
    } else {
      this.activeMethod = 'recovery';
    }
  }

  setMethod(method: TwoFactorMethod): void {
    this.activeMethod = method;
    this.errorMessage = undefined;
  }

  onSubmitTotp(): void {
    this.submitting = true;
    this.errorMessage = undefined;

    this.authApi.loginTwoFactor({
      code: this.totpCode,
      rememberMachine: this.rememberMachine,
      returnUrl: this.returnUrl || undefined
    }).subscribe({
      next: (result) => this.handleResult(result),
      error: (error) => this.handleError(error)
    });
  }

  sendEmailCode(): void {
    this.sendingEmail = true;
    this.errorMessage = undefined;

    this.authApi.sendTwoFactorEmail().subscribe({
      next: (result) => {
        this.sendingEmail = false;
        if (result.success) {
          this.emailSent = true;
        } else {
          this.errorMessage = serverMessageText(this.translate, result.errorMessage, TWO_FACTOR_MESSAGES, 'TWO_FACTOR_LOGIN.ERROR_SEND_EMAIL');
        }
      },
      error: (error) => {
        this.sendingEmail = false;
        this.errorMessage = httpErrorText(this.translate, error, TWO_FACTOR_MESSAGES, 'TWO_FACTOR_LOGIN.ERROR_SEND_EMAIL');
      }
    });
  }

  onSubmitEmail(): void {
    this.submitting = true;
    this.errorMessage = undefined;

    this.authApi.loginTwoFactorEmail({
      code: this.emailCode,
      rememberMachine: this.rememberMachine,
      returnUrl: this.returnUrl || undefined
    }).subscribe({
      next: (result) => this.handleResult(result),
      error: (error) => this.handleError(error)
    });
  }

  onSubmitRecovery(): void {
    this.submitting = true;
    this.errorMessage = undefined;

    this.authApi.loginRecovery({
      recoveryCode: this.recoveryCode,
      returnUrl: this.returnUrl || undefined
    }).subscribe({
      next: (result) => this.handleResult(result),
      error: (error) => this.handleError(error)
    });
  }

  private handleResult(result: { success: boolean; redirectUrl?: string; errorMessage?: string }): void {
    this.submitting = false;
    if (result.success) {
      // Use redirectUrl from result, or fall back to returnUrl, or manage page
      const redirectTo = result.redirectUrl || this.returnUrl;
      if (redirectTo) {
        window.location.href = redirectTo;
      } else {
        this.router.navigate(['/', this.tenantId, 'manage']);
      }
    } else {
      this.errorMessage = serverMessageText(this.translate, result.errorMessage, TWO_FACTOR_MESSAGES, 'TWO_FACTOR_LOGIN.ERROR_VERIFICATION_FAILED');
    }
  }

  private handleError(error: unknown): void {
    this.submitting = false;
    this.errorMessage = httpErrorText(this.translate, error, TWO_FACTOR_MESSAGES, 'COMMON.ERROR_GENERIC');
  }
}
