import { HttpErrorResponse } from '@angular/common/http';

/**
 * Turns a failure answer of the identity API into the text the sign-in card shows (AB#8543).
 *
 * Order (Odin, AB#8543): a code the server sends wins (today only the HTTP status 429 of the
 * sign-in rate limit; the result DTOs carry no error code yet), then a known fixed English sentence
 * of `AuthApiController` maps to a translated, sentence-case text that says what to do next, and
 * anything unmapped shows the server's own text unchanged, so the cause is never hidden behind a
 * generic "error". Only when the server sent no text at all does the page's fallback text appear.
 * Text matching is a stopgap until the API sends stable error codes (Known limitation of AB#8537).
 * Presentation only - the request, the result handling and the navigation stay as they are.
 */
export type ServerMessageMap = Readonly<Record<string, string>>;

/** The part of TranslateService this file needs. */
export interface Translator {
  instant(key: string): string;
}

/** Key of the shared "too many attempts" text, sent with HTTP 429 by the sign-in rate limit. */
export const TOO_MANY_ATTEMPTS_KEY = 'COMMON.ERROR_TOO_MANY_ATTEMPTS';

/** Key for a known server sentence (compared trimmed and case-insensitively), else undefined. */
export function serverMessageKey(message: string | null | undefined, known: ServerMessageMap): string | undefined {
  const normalized = (message ?? '').trim().toLowerCase();
  if (!normalized) {
    return undefined;
  }
  return Object.entries(known).find(([text]) => text.trim().toLowerCase() === normalized)?.[1];
}

/** The text to show for a result's error message: mapped translation, else the server text, else the fallback. */
export function serverMessageText(
  translate: Translator,
  message: string | null | undefined,
  known: ServerMessageMap,
  fallbackKey: string
): string {
  const key = serverMessageKey(message, known);
  if (key) {
    return translate.instant(key);
  }
  const raw = (message ?? '').trim();
  return raw || translate.instant(fallbackKey);
}

/** The server message inside a failed HTTP call (`errorMessage` or `message` of the body), if any. */
export function httpErrorMessage(error: unknown): string | undefined {
  const body = (error as { error?: { message?: string; errorMessage?: string } } | null)?.error;
  return typeof body === 'object' && body ? body.errorMessage ?? body.message : undefined;
}

/** The text to show for a failed HTTP call: 429 by its status, then like {@link serverMessageText}. */
export function httpErrorText(translate: Translator, error: unknown, known: ServerMessageMap, fallbackKey: string): string {
  if (error instanceof HttpErrorResponse && error.status === 429) {
    return translate.instant(TOO_MANY_ATTEMPTS_KEY);
  }
  return serverMessageText(translate, httpErrorMessage(error), known, fallbackKey);
}

/** Sentences of the second-factor endpoints (AuthApiController login-2fa, -email, -recovery). */
export const TWO_FACTOR_MESSAGES: ServerMessageMap = {
  'Invalid authenticator code': 'TWO_FACTOR_LOGIN.ERROR_INVALID_CODE',
  'Invalid email verification code': 'TWO_FACTOR_LOGIN.ERROR_INVALID_EMAIL_CODE',
  'Invalid recovery code': 'TWO_FACTOR_LOGIN.ERROR_INVALID_RECOVERY_CODE',
  'Two-factor authentication session expired. Please login again.': 'TWO_FACTOR_LOGIN.ERROR_SESSION_EXPIRED',
  'Account is locked out': 'COMMON.ERROR_LOCKED_OUT',
  'No email address associated with this account': 'TWO_FACTOR_LOGIN.ERROR_NO_EMAIL'
};

/** Sentences of the LDAP sign-in endpoint; other directory texts are shown as the server sends them. */
export const LDAP_MESSAGES: ServerMessageMap = {
  'Invalid username or password': 'LDAP_LOGIN.ERROR_AUTH_FAILED',
  'LDAP authentication failed': 'LDAP_LOGIN.ERROR_AUTH_FAILED',
  'Invalid authentication scheme': 'LDAP_LOGIN.ERROR_INVALID_PROVIDER',
  'Self-registration is not allowed for this provider': 'LDAP_LOGIN.ERROR_NO_SELF_REGISTRATION',
  'Account is locked out': 'COMMON.ERROR_LOCKED_OUT'
};

/** Sentences of the forgot-password endpoint. */
export const FORGOT_PASSWORD_MESSAGES: ServerMessageMap = {
  'Email is required': 'FORGOT_PASSWORD.ERROR_ENTER_EMAIL'
};

/** Sentences of the reset-password endpoint. */
export const RESET_PASSWORD_MESSAGES: ServerMessageMap = {
  'Invalid reset token': 'RESET_PASSWORD.ERROR_LINK_EXPIRED',
  'Passwords do not match': 'COMMON.PASSWORDS_MISMATCH'
};
