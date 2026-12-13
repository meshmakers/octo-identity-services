import { HttpErrorResponse } from '@angular/common/http';
import {
  FORGOT_PASSWORD_MESSAGES,
  httpErrorText,
  LDAP_MESSAGES,
  RESET_PASSWORD_MESSAGES,
  serverMessageKey,
  serverMessageText,
  TOO_MANY_ATTEMPTS_KEY,
  TWO_FACTOR_MESSAGES
} from './server-message';
import en from '../../../assets/i18n/en.json';

/**
 * AB#8543 (Odin): a code the server sends wins (HTTP 429), a known sentence maps to a translated text, and anything
 * unmapped shows the server's own text - never a generic "error" that hides the cause.
 */
describe('server message mapping (AB#8543)', () => {
  const translate = { instant: (key: string) => `t:${key}` };

  it('maps a known sentence trimmed and case-insensitively', () => {
    expect(serverMessageKey('  invalid AUTHENTICATOR code ', TWO_FACTOR_MESSAGES)).toBe('TWO_FACTOR_LOGIN.ERROR_INVALID_CODE');
    expect(serverMessageText(translate, 'Invalid recovery code', TWO_FACTOR_MESSAGES, 'F'))
      .toBe('t:TWO_FACTOR_LOGIN.ERROR_INVALID_RECOVERY_CODE');
  });

  it('shows an unmapped server text unchanged', () => {
    expect(serverMessageKey('The directory is in maintenance', LDAP_MESSAGES)).toBeUndefined();
    expect(serverMessageText(translate, ' The directory is in maintenance ', LDAP_MESSAGES, 'LDAP_LOGIN.ERROR_AUTH_FAILED'))
      .toBe('The directory is in maintenance');
  });

  it('uses the fallback only when the server sent no text', () => {
    expect(serverMessageText(translate, '', LDAP_MESSAGES, 'F')).toBe('t:F');
    expect(serverMessageText(translate, undefined, LDAP_MESSAGES, 'F')).toBe('t:F');
    expect(httpErrorText(translate, new Error('offline'), TWO_FACTOR_MESSAGES, 'F')).toBe('t:F');
  });

  it('takes the rate limit (429) by its status, before any text', () => {
    const limited = new HttpErrorResponse({ status: 429, error: { errorMessage: 'Too many sign-in attempts' } });
    expect(httpErrorText(translate, limited, TWO_FACTOR_MESSAGES, 'F')).toBe(`t:${TOO_MANY_ATTEMPTS_KEY}`);
  });

  it('reads errorMessage or message of an error body', () => {
    const tokenRefused = new HttpErrorResponse({ status: 400, error: { errorMessage: 'Invalid reset token' } });
    const unmapped = new HttpErrorResponse({ status: 400, error: { message: 'Reset is disabled for this tenant' } });

    expect(httpErrorText(translate, tokenRefused, RESET_PASSWORD_MESSAGES, 'F')).toBe('t:RESET_PASSWORD.ERROR_LINK_EXPIRED');
    expect(httpErrorText(translate, unmapped, RESET_PASSWORD_MESSAGES, 'F')).toBe('Reset is disabled for this tenant');
  });

  it('points every mapped key at an existing translation', () => {
    const lookup = (key: string): unknown =>
      key.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], en);
    const keys = [
      TOO_MANY_ATTEMPTS_KEY,
      ...Object.values(TWO_FACTOR_MESSAGES),
      ...Object.values(LDAP_MESSAGES),
      ...Object.values(FORGOT_PASSWORD_MESSAGES),
      ...Object.values(RESET_PASSWORD_MESSAGES)
    ];

    for (const key of keys) {
      expect(typeof lookup(key), key).toBe('string');
    }
  });
});
