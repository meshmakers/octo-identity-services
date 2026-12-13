import { Component, OnInit, inject, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { ErrorContext } from '../../core/models/error.models';
import { AuthApiService } from '../../core/services/auth-api.service';
import {
  EXTERNAL_LOGIN_ERROR_MESSAGES,
  OAUTH_ERROR_MESSAGES,
  serverMessageKey
} from '../../core/utils/server-message';

/**
 * The error page on the Deep Sea sign-in card (AB#8544).
 *
 * It says in one sentence-case sentence what happened (known OAuth codes and the fixed sentences of
 * the external-login callback are translated; anything else gets the generic sentence - raw server
 * text never reaches the page body, only the collapsed technical details), shows an error id for
 * support in a read-only, copyable field and offers one primary way back: to the application when
 * the server resolved its registered ClientUri, otherwise to sign-in.
 *
 * Presentation only: the query parameters and the error-context lookup are read as before.
 */
@Component({
  selector: 'app-error',
  standalone: true,
  imports: [TranslatePipe, AuthCardComponent],
  template: `
    <app-auth-card [title]="title">
      <div class="auth-alert auth-alert--error" role="alert" data-testid="error-message">{{ message }}</div>

      @if (hint) {
        <p class="auth-intro" data-testid="error-hint">{{ hint }}</p>
      }

      @if (supportId) {
        <div class="auth-field error-support">
          <label for="error-support-id">{{ 'ERROR_PAGE.SUPPORT_ID_LABEL' | translate }}</label>
          <div class="error-support__row">
            <input
              class="auth-input error-support__value"
              id="error-support-id"
              type="text"
              readonly
              spellcheck="false"
              [value]="supportId"
              (focus)="selectAll($event)" />
            <button
              type="button"
              class="auth-btn auth-btn--secondary error-support__copy"
              data-testid="error-copy"
              (click)="copySupportId()">
              {{ 'ERROR_PAGE.COPY' | translate }}
            </button>
          </div>
          <span class="error-support__status" role="status">{{ copied ? ('ERROR_PAGE.COPIED' | translate) : '' }}</span>
        </div>
      }

      @if (error.clientUrl) {
        <a class="auth-btn auth-btn--primary" data-testid="error-primary" [href]="error.clientUrl">
          {{ 'ERROR_PAGE.BACK_TO_APP' | translate: { app: error.clientName || appFallback } }}
        </a>
        <div class="auth-links">
          <a [href]="signInUrl">{{ 'ERROR_PAGE.BACK_TO_SIGN_IN' | translate }}</a>
        </div>
      } @else {
        <a class="auth-btn auth-btn--primary" data-testid="error-primary" [href]="signInUrl">
          {{ 'ERROR_PAGE.BACK_TO_SIGN_IN' | translate }}
        </a>
      }

      @if (hasTechnicalDetails) {
        <details class="error-technical" data-testid="error-technical">
          <summary>{{ 'ERROR_PAGE.TECHNICAL_DETAILS' | translate }}</summary>
          <dl>
            @if (error.error) {
              <dt>{{ 'ERROR_PAGE.DETAIL_ERROR' | translate }}</dt>
              <dd><code>{{ error.error }}</code></dd>
            }
            @if (detailMessage) {
              <dt>{{ 'ERROR_PAGE.DETAIL_DESCRIPTION' | translate }}</dt>
              <dd><code>{{ detailMessage }}</code></dd>
            }
            @if (error.errorDescription) {
              <dt>{{ 'ERROR_PAGE.DETAIL_DESCRIPTION' | translate }}</dt>
              <dd><code>{{ error.errorDescription }}</code></dd>
            }
            @if (error.clientId) {
              <dt>{{ 'ERROR_PAGE.DETAIL_APPLICATION' | translate }}</dt>
              <dd><code>{{ error.clientId }}</code></dd>
            }
            @if (error.requestId) {
              <dt>{{ 'ERROR_PAGE.DETAIL_REQUEST_ID' | translate }}</dt>
              <dd><code>{{ error.requestId }}</code></dd>
            }
            @if (error.activityId) {
              <dt>{{ 'ERROR_PAGE.DETAIL_ACTIVITY_ID' | translate }}</dt>
              <dd><code>{{ error.activityId }}</code></dd>
            }
          </dl>
        </details>
      }
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './error.component.scss'
})
export class ErrorComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private authApi = inject(AuthApiService);
  private cdr = inject(ChangeDetectorRef);
  private translateService = inject(TranslateService);

  error: ErrorContext = {};
  /** The opaque id the authorize endpoint passes; shown for support when nothing better resolved. */
  errorId?: string;
  copied = false;

  get tenantId(): string {
    return this.route.snapshot.params['tenantId'] || 'System';
  }

  get signInUrl(): string {
    return '/' + this.tenantId + '/login';
  }

  get appFallback(): string {
    return this.translateService.instant('ERROR_PAGE.APP_FALLBACK');
  }

  /** The id support can look up: the trace (activity) id, else the request id, else the error id. */
  get supportId(): string | undefined {
    return this.error.activityId || this.error.requestId || this.errorId || undefined;
  }

  get title(): string {
    switch (this.error.kind) {
      case 'clientNotRegistered':
        return this.translateService.instant('ERROR_PAGE.TITLE_CLIENT_NOT_REGISTERED');
      case 'invalidRedirectUri':
        return this.translateService.instant('ERROR_PAGE.TITLE_INVALID_REDIRECT');
      default:
        return this.translateService.instant('ERROR_PAGE.TITLE_GENERIC');
    }
  }

  get message(): string {
    const app = this.error.clientName || this.error.clientId || this.appFallback;
    switch (this.error.kind) {
      case 'clientNotRegistered':
        // Registered-but-disabled and never-registered are indistinguishable from
        // here, so the copy names both rather than guessing.
        return this.translateService.instant('ERROR_PAGE.MSG_CLIENT_NOT_REGISTERED',
          { app, tenant: this.tenantId });
      case 'invalidRedirectUri':
        return this.translateService.instant('ERROR_PAGE.MSG_INVALID_REDIRECT', { app });
      default:
        return this.translateService.instant(this.messageKey ?? 'ERROR_PAGE.MSG_GENERIC');
    }
  }

  get hint(): string | null {
    switch (this.error.kind) {
      case 'clientNotRegistered':
      case 'invalidRedirectUri':
        return this.translateService.instant('ERROR_PAGE.HINT_CONFIG');
      default:
        return null;
    }
  }

  /** A server text that is not translated: kept for support, only in the technical details. */
  get detailMessage(): string | undefined {
    const raw = this.error.errorMessage?.trim();
    if (!raw || serverMessageKey(raw, EXTERNAL_LOGIN_ERROR_MESSAGES)) {
      return undefined;
    }
    return raw;
  }

  get hasTechnicalDetails(): boolean {
    return !!(this.error.error || this.detailMessage || this.error.errorDescription || this.error.clientId
      || this.error.requestId || this.error.activityId);
  }

  ngOnInit(): void {
    const queryParams = this.route.snapshot.queryParams;

    // The external-login callback redirects with readable query parameters; the
    // authorize endpoint only ever passes an opaque errorId, which has to be
    // resolved server-side.
    this.error = {
      requestId: queryParams['requestId'],
      errorMessage: queryParams['error'] || queryParams['errorMessage'],
      errorDescription: queryParams['error_description'] || queryParams['errorDescription']
    };

    const errorId = queryParams['errorId'];
    if (errorId) {
      this.errorId = errorId;
      this.authApi.getErrorContext(errorId).subscribe({
        next: (context) => {
          // Keep whatever the query parameters carried; the resolved context wins.
          this.error = { ...this.error, ...context };
          this.cdr.markForCheck();
        },
        // A failed lookup (unknown or expired error id) keeps the generic sentence and the
        // error id for support - the page never ends empty.
        error: () => this.cdr.markForCheck()
      });
    }
  }

  selectAll(event: Event): void {
    (event.target as HTMLInputElement | null)?.select();
  }

  copySupportId(): void {
    const id = this.supportId;
    if (!id) {
      return;
    }
    const done = () => {
      this.copied = true;
      this.cdr.markForCheck();
    };
    const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined;
    if (clipboard?.writeText) {
      clipboard.writeText(id).then(done, () => this.selectField());
    } else {
      this.selectField();
    }
  }

  /** Without clipboard access the field is selected, so Ctrl/Cmd+C copies it. */
  private selectField(): void {
    (document.getElementById('error-support-id') as HTMLInputElement | null)?.select();
  }

  /** Translation key for a known external-login sentence or OAuth code, else undefined. */
  private get messageKey(): string | undefined {
    return serverMessageKey(this.error.errorMessage, EXTERNAL_LOGIN_ERROR_MESSAGES)
      ?? serverMessageKey(this.error.error, OAUTH_ERROR_MESSAGES)
      ?? serverMessageKey(this.error.errorMessage, OAUTH_ERROR_MESSAGES);
  }
}
