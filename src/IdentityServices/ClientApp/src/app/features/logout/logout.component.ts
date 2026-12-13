import { Component, OnInit, inject, ChangeDetectionStrategy } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { TranslatePipe } from '@ngx-translate/core';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { LogoutContext } from '../../core/models/login.models';

/**
 * Logout confirmation on the Deep Sea sign-in card (AB#8544). The logout call, the sign-out iframe
 * for single logout and the redirect to the logged-out page are unchanged.
 */
@Component({
  selector: 'app-logout',
  standalone: true,
  imports: [TranslatePipe, AuthCardComponent],
  template: `
    <app-auth-card [title]="'LOGOUT.TITLE' | translate">
      @if (loading) {
        <div class="auth-loading" role="status">
          <span class="auth-spinner" aria-hidden="true"></span>
          <span>{{ 'COMMON.LOADING' | translate }}</span>
        </div>
      } @else {
        <p class="auth-intro" data-testid="logout-prompt">{{ 'LOGOUT.PROMPT' | translate }}</p>

        @if (context?.clientName) {
          <p class="auth-intro" data-testid="logout-client">
            {{ 'LOGOUT.CLIENT_INFO' | translate }} <strong>{{ context!.clientName }}</strong>
          </p>
        }

        <button
          type="button"
          class="auth-btn auth-btn--primary"
          data-testid="logout-confirm"
          [attr.aria-busy]="submitting"
          [disabled]="submitting"
          (click)="onLogout()">
          @if (submitting) { <span class="auth-spinner" aria-hidden="true"></span> }
          {{ (submitting ? 'LOGOUT.SIGNING_OUT' : 'LOGOUT.SIGN_OUT') | translate }}
        </button>
        <button
          type="button"
          class="auth-btn auth-btn--secondary"
          data-testid="logout-cancel"
          [disabled]="submitting"
          (click)="onCancel()">
          {{ 'COMMON.CANCEL' | translate }}
        </button>
      }
    </app-auth-card>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './logout.component.scss'
})
export class LogoutComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private authApi = inject(AuthApiService);

  loading = true;
  submitting = false;
  context?: LogoutContext;
  logoutId = '';

  ngOnInit(): void {
    this.logoutId = this.route.snapshot.queryParams['logoutId'] || '';
    this.loadContext();
  }

  private loadContext(): void {
    if (!this.logoutId) {
      this.loading = false;
      return;
    }

    this.authApi.getLogoutContext(this.logoutId).subscribe({
      next: (context) => {
        this.context = context;
        this.loading = false;

        // Auto logout if no prompt needed
        if (!context.showLogoutPrompt) {
          this.onLogout();
        }
      },
      error: () => {
        this.loading = false;
      }
    });
  }

  onLogout(): void {
    this.submitting = true;

    this.authApi.logout({ logoutId: this.logoutId }).subscribe({
      next: (result) => {
        console.log('[SLO] Logout result:', result);

        const tenantId = this.route.snapshot.params['tenantId'] || 'System';

        // Build logged-out URL with optional return URI from IdentityServer context
        let loggedOutUrl = `/${tenantId}/logged-out`;

        if (result.postLogoutRedirectUri) {
          loggedOutUrl += `?returnUri=${encodeURIComponent(result.postLogoutRedirectUri)}`;
        }

        // Execute sign-out iframe if provided (for federated sign-out / SLO)
        if (result.signOutIframeUrl) {
          console.log('[SLO] Creating sign-out iframe with URL:', result.signOutIframeUrl);

          // Create hidden iframe to trigger sign-out at other apps
          const iframe = document.createElement('iframe');
          iframe.style.display = 'none';
          iframe.src = result.signOutIframeUrl;
          document.body.appendChild(iframe);

          // Wait for iframe to load before redirecting to ensure clients are notified
          iframe.onload = () => {
            console.log('[SLO] Sign-out iframe loaded successfully');
            // Give a small additional delay for client iframes to process
            setTimeout(() => {
              window.location.href = loggedOutUrl;
            }, 500);
          };

          iframe.onerror = (err) => {
            console.error('[SLO] Sign-out iframe failed to load:', err);
          };

          // Fallback timeout in case iframe fails to load
          setTimeout(() => {
            console.log('[SLO] Fallback timeout - redirecting');
            window.location.href = loggedOutUrl;
          }, 3000);
        } else {
          console.log('[SLO] No signOutIframeUrl provided - skipping federated logout');
          window.location.href = loggedOutUrl;
        }
      },
      error: () => {
        this.submitting = false;
      }
    });
  }

  onCancel(): void {
    window.history.back();
  }
}
