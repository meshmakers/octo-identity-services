import { providerBrand, providerLabel } from './external-provider-button.component';
import { ExternalProvider } from '../../../core/models/login.models';

/**
 * AB#8542 (Freya's changes 2 and 8): Google and Microsoft buttons get their brand look and the
 * translated "Sign in with …" label; a parent tenant whose display name is the server's English
 * fallback "Login via <id>" gets the translated LOGIN.SIGN_IN_VIA_PARENT; any other display name stays.
 */
describe('external provider button labels (AB#8542)', () => {
  const provider = (p: Partial<ExternalProvider>): ExternalProvider =>
    ({ scheme: 'meshtest:Other', displayName: 'Other', isLdap: false, isParentTenant: false, ...p });

  it('brands Google from the scheme name after the tenant prefix', () => {
    const google = provider({ scheme: 'meshtest:Google', displayName: 'Google' });
    expect(providerBrand(google)).toBe('google');
    expect(providerLabel(google)).toEqual({ key: 'LOGIN.SIGN_IN_WITH_GOOGLE' });
  });

  it('brands Microsoft only for an exact Microsoft name', () => {
    expect(providerBrand(provider({ scheme: 'meshtest:microsoft', displayName: 'Contoso' }))).toBe('microsoft');
    expect(providerBrand(provider({ scheme: 'meshtest:corp', displayName: 'Microsoft' }))).toBe('microsoft');
    expect(providerLabel(provider({ scheme: 'meshtest:microsoft', displayName: 'Microsoft' })))
      .toEqual({ key: 'LOGIN.SIGN_IN_WITH_MICROSOFT' });
  });

  it('keeps ambiguous names neutral (conservative heuristic)', () => {
    for (const [scheme, displayName] of [
      ['meshtest:corp', 'Azure Entra ID'],
      ['meshtest:googleworkspace', 'Google Workspace'],
      ['meshtest:sso', 'Microsoft 365 SSO'],
      ['meshtest:entra', 'Company SSO']
    ]) {
      const p = provider({ scheme, displayName });
      expect(providerBrand(p)).toBe('neutral');
      expect(providerLabel(p)).toEqual({ text: displayName });
    }
  });

  it('keeps LDAP and other providers neutral with their display name', () => {
    const ldap = provider({ scheme: 'meshtest:Google-LDAP', displayName: 'Company LDAP', isLdap: true });
    expect(providerBrand(ldap)).toBe('neutral');
    expect(providerLabel(ldap)).toEqual({ text: 'Company LDAP' });
    expect(providerLabel(provider({}))).toEqual({ text: 'Other' });
  });

  it('translates the server fallback label of a parent tenant', () => {
    const parent = provider({ scheme: 'octo-tenant-meshmakers', displayName: 'Login via meshmakers', isParentTenant: true });
    expect(providerBrand(parent)).toBe('neutral');
    expect(providerLabel(parent)).toEqual({ key: 'LOGIN.SIGN_IN_VIA_PARENT', params: { tenant: 'meshmakers' } });
  });

  it('keeps a parent tenant display name an administrator chose', () => {
    const parent = provider({ scheme: 'octo-tenant-meshmakers', displayName: 'meshmakers staff', isParentTenant: true });
    expect(providerLabel(parent)).toEqual({ text: 'meshmakers staff' });
  });
});
