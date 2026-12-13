import { Component, OnInit, inject, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { HttpClient } from '@angular/common/http';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';

interface TenantDiscoveryResult {
  found: boolean;
  tenants: { tenantId: string }[];
  message?: string;
}

@Component({
  selector: 'app-tenant-discovery',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    TranslatePipe,
    AuthCardComponent
  ],
  templateUrl: './tenant-discovery.component.html',
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './tenant-discovery.component.scss'
})
export class TenantDiscoveryComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private http = inject(HttpClient);
  private translate = inject(TranslateService);

  // State
  step: 'input' | 'select' | 'error' = 'input';
  loading = false;
  errorMessage?: string;
  /** Presentation only: a rate limit is a wait (warning style), every other error a failure (AB#8542). */
  errorTone: 'error' | 'warning' = 'error';

  /**
   * The entered name, HTML-escaped and bold, for the one parameterised prompt
   * TENANT_DISCOVERY.MULTIPLE_FOUND_SELECT (rendered with [innerHTML]; Angular sanitizes it too).
   */
  get boldName(): string {
    const escaped = this.emailOrUsername
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
    return `<strong>${escaped}</strong>`;
  }

  // Form data
  emailOrUsername = '';
  selectedTenant = '';

  // Results
  discoveredTenants: string[] = [];

  // OAuth return URL (the original /connect/authorize URL)
  private returnUrl = '';

  // AB#5311: the tenant subtree an app host serves. Set by the middleware from
  // `acr_values=tenant_scope:{id}`; the lookup then returns only tenants below
  // it. Absent for clients that serve every tenant.
  private scopeTenantId = '';

  ngOnInit(): void {
    this.returnUrl = this.route.snapshot.queryParams['returnUrl'] || '';
    this.scopeTenantId = this.route.snapshot.queryParams['scopeTenantId'] || '';

    // knownTenants from session cookies are unreliable — they reflect browser
    // sessions from any previous user, not the current user's memberships.
    // Always require email/username input to verify tenant access via the
    // lookup endpoint. This prevents showing tenants the user doesn't belong to.
  }

  onLookup(): void {
    if (!this.emailOrUsername.trim() || !this.returnUrl) {
      return;
    }

    this.loading = true;
    this.errorMessage = undefined;
    this.errorTone = 'error';

    // POST directly to /api/tenant-discovery/lookup (no tenant prefix)
    this.http.post<TenantDiscoveryResult>('/api/tenant-discovery/lookup', {
      emailOrUsername: this.emailOrUsername.trim(),
      scopeTenantId: this.scopeTenantId || undefined
    }).subscribe({
      next: (result) => {
        this.loading = false;

        if (!result.found || result.tenants.length === 0) {
          this.step = 'error';
          this.errorMessage = result.message || this.translate.instant('TENANT_DISCOVERY.ERROR_NOT_FOUND');
          return;
        }

        if (result.tenants.length === 1) {
          // Single tenant — redirect immediately
          this.redirectWithTenant(result.tenants[0].tenantId);
          return;
        }

        // Multiple tenants — show selection
        this.discoveredTenants = result.tenants.map(t => t.tenantId);
        this.selectedTenant = this.discoveredTenants[0];
        this.step = 'select';
      },
      error: (err) => {
        this.loading = false;
        if (err.status === 429) {
          this.step = 'error';
          this.errorMessage = this.translate.instant('TENANT_DISCOVERY.ERROR_RATE_LIMIT');
          this.errorTone = 'warning';
        } else {
          this.step = 'error';
          this.errorMessage = this.translate.instant('TENANT_DISCOVERY.ERROR_GENERIC');
        }
      }
    });
  }

  onSelectTenant(): void {
    if (this.selectedTenant) {
      this.redirectWithTenant(this.selectedTenant);
    }
  }

  onBack(): void {
    this.step = 'input';
    this.errorMessage = undefined;
    this.discoveredTenants = [];
  }

  private redirectWithTenant(tenantId: string): void {
    // Append acr_values=tenant:{tenantId} to the original authorize URL
    try {
      const url = new URL(this.returnUrl, window.location.origin);
      const existingAcr = url.searchParams.get('acr_values') || '';
      const tenantAcr = `tenant:${tenantId}`;
      const newAcr = existingAcr ? `${existingAcr} ${tenantAcr}` : tenantAcr;
      url.searchParams.set('acr_values', newAcr);
      window.location.href = url.toString();
    } catch {
      // Fallback: simple string concatenation
      const separator = this.returnUrl.includes('?') ? '&' : '?';
      window.location.href = `${this.returnUrl}${separator}acr_values=${encodeURIComponent(`tenant:${tenantId}`)}`;
    }
  }
}
