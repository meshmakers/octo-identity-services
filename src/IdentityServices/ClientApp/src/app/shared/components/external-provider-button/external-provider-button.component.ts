import { Component, Input, Output, EventEmitter, ChangeDetectionStrategy } from '@angular/core';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { IconDefinition } from '@fortawesome/fontawesome-svg-core';
import { faFacebook, faApple } from '@fortawesome/free-brands-svg-icons';
import { faBuilding, faKey, faNetworkWired, faRightToBracket } from '@fortawesome/free-solid-svg-icons';
import { TranslatePipe } from '@ngx-translate/core';
import { ExternalProvider } from '../../../core/models/login.models';

/** Brand look of a provider button: Google and Microsoft follow their brand guidelines, the rest is neutral. */
export type ProviderBrand = 'google' | 'microsoft' | 'neutral';

/** A translation key with parameters, or a literal label (the server's display name). */
export interface ProviderLabel {
  key?: string;
  params?: Record<string, string>;
  text?: string;
}

/**
 * The server's fallback display name of a parent-tenant provider (AuthApiController `Login via {id}`,
 * also stored by AdminProvisioningService). Only this exact form is replaced by a translated label;
 * a display name an administrator chose stays as it is.
 */
const PARENT_FALLBACK_LABEL = /^Login via (.+)$/;

/**
 * The name part of a scheme (`<tenant>:<provider name>`), lower case. Provider schemes carry the tenant
 * prefix (AuthApiController filters on it), so the brand is derived from the part after it.
 */
function schemeName(scheme: string): string {
  const index = scheme.lastIndexOf(':');
  return (index >= 0 ? scheme.substring(index + 1) : scheme).toLowerCase();
}

const GOOGLE_NAMES = new Set(['google']);
const MICROSOFT_NAMES = new Set(['microsoft']);

/**
 * Brand of a provider (conservative, AB#8542). The DTO carries no provider type, so the brand is
 * taken only from an exact, unambiguous name: the scheme name after the tenant prefix or the display
 * name is exactly "Google" or "Microsoft" (case-insensitive). Everything else ("Company SSO",
 * "Azure Entra ID", "Google Workspace") gets the neutral button.
 */
export function providerBrand(provider: ExternalProvider): ProviderBrand {
  if (provider.isParentTenant || provider.isLdap) {
    return 'neutral';
  }
  const names = [schemeName(provider.scheme), (provider.displayName ?? '').trim().toLowerCase()];
  if (names.some(n => GOOGLE_NAMES.has(n))) {
    return 'google';
  }
  if (names.some(n => MICROSOFT_NAMES.has(n))) {
    return 'microsoft';
  }
  return 'neutral';
}

/** Label of a provider button (AB#8542, Freya's changes 2 and 8 on AB#8542). */
export function providerLabel(provider: ExternalProvider): ProviderLabel {
  if (provider.isParentTenant) {
    const match = PARENT_FALLBACK_LABEL.exec(provider.displayName ?? '');
    return match ? { key: 'LOGIN.SIGN_IN_VIA_PARENT', params: { tenant: match[1] } } : { text: provider.displayName };
  }
  switch (providerBrand(provider)) {
    case 'google':
      return { key: 'LOGIN.SIGN_IN_WITH_GOOGLE' };
    case 'microsoft':
      return { key: 'LOGIN.SIGN_IN_WITH_MICROSOFT' };
    default:
      return { text: provider.displayName };
  }
}

/**
 * One external identity-provider button of the sign-in card. Google ("G" mark) and Microsoft
 * (four-square logo) follow the providers' brand guidelines in a light and a dark variant; LDAP, parent
 * tenants and other providers are neutral secondary buttons with an icon. Brand colours live only in
 * styles/_provider-brands.scss.
 */
@Component({
  selector: 'app-external-provider-button',
  standalone: true,
  imports: [FontAwesomeModule, TranslatePipe],
  template: `
    <button
      type="button"
      class="auth-btn idp-btn"
      [class.idp-btn--google]="brand === 'google'"
      [class.idp-btn--microsoft]="brand === 'microsoft'"
      [class.auth-btn--secondary]="brand === 'neutral'"
      [attr.data-scheme]="provider.scheme"
      (click)="onLogin()"
      [disabled]="disabled">
      @switch (brand) {
        @case ('google') {
          <svg class="idp-mark" width="18" height="18" viewBox="0 0 48 48" aria-hidden="true" focusable="false">
            <path class="idp-google-red" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>
            <path class="idp-google-blue" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/>
            <path class="idp-google-yellow" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/>
            <path class="idp-google-green" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/>
          </svg>
        }
        @case ('microsoft') {
          <svg class="idp-mark" width="16" height="16" viewBox="0 0 21 21" aria-hidden="true" focusable="false">
            <rect class="idp-ms-red" x="1" y="1" width="9" height="9"/>
            <rect class="idp-ms-green" x="11" y="1" width="9" height="9"/>
            <rect class="idp-ms-blue" x="1" y="11" width="9" height="9"/>
            <rect class="idp-ms-yellow" x="11" y="11" width="9" height="9"/>
          </svg>
        }
        @default {
          <fa-icon [icon]="icon" aria-hidden="true"></fa-icon>
        }
      }
      <span class="idp-btn__label">
        @if (label.key) {
          {{ label.key | translate: label.params }}
        } @else {
          {{ label.text }}
        }
      </span>
    </button>
  `,
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './external-provider-button.component.scss'
})
export class ExternalProviderButtonComponent {
  @Input({ required: true }) provider!: ExternalProvider;
  @Input() disabled = false;
  @Output() login = new EventEmitter<ExternalProvider>();

  get brand(): ProviderBrand {
    return providerBrand(this.provider);
  }

  get label(): ProviderLabel {
    return providerLabel(this.provider);
  }

  get icon(): IconDefinition {
    if (this.provider.isParentTenant) {
      return faBuilding;
    }
    if (this.provider.isLdap) {
      return faKey;
    }
    const name = schemeName(this.provider.scheme);
    if (name.includes('facebook')) {
      return faFacebook;
    }
    if (name.includes('apple')) {
      return faApple;
    }
    if (name.includes('ldap') || name.includes('activedirectory')) {
      return faNetworkWired;
    }
    return faRightToBracket;
  }

  onLogin(): void {
    this.login.emit(this.provider);
  }
}
