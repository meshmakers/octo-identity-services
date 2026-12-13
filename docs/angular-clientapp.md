---
description: "Angular ClientApp (Deep Sea theme): build, lint, toolchain, theme layer, device flow, i18n, SPA version, API controllers"
applies_to: "src/IdentityServices/ClientApp/**"
---

# Angular ClientApp (Deep Sea theme)

The Identity Services includes an Angular SPA frontend in `src/IdentityServices/ClientApp/`. It is styled with the
Deep Sea theme of Refinery Studio (Feature AB#8537); see "Theme layer" below. The former LCARS style is retired.

## Angular Build Commands

```bash
cd src/IdentityServices/ClientApp

# Install dependencies
npm install

# Development server
npm start

# Production build
npm run build

# Linting (REQUIRED before every commit)
npm run lint
```

## Linting (REQUIRED)

**CRITICAL: Always run the linter before every commit!**

```bash
cd src/IdentityServices/ClientApp
npx ng lint
```

The CI/CD pipeline will fail if there are any lint errors. Common issues:
- **Unused imports**: Run with `--fix` flag to auto-remove (`npx ng lint --fix`)
- **Unused variables**: Prefix with `_` (e.g., `_unusedParam`)
- **Empty functions**: Add a comment or remove the empty function

## Toolchain

- Build, serve and extract-i18n run on `@angular/build` (esbuild/Vite); `@angular-devkit/build-angular`
  is gone. The `application` builder writes a **flat `dist/`** (`outputPath.browser: ""`) because
  `IdentityServices.csproj` copies `ClientApp/dist/**` to `wwwroot` and checks for `dist/index.html`.
- Unit tests: Vitest on jsdom via `@angular/build:unit-test` (same setup as Refinery Studio).
  Run `npm test` (= `ng test --watch=false`) in `ClientApp`; a single spec:
  `npm test -- --include='**/device-confirm.component.spec.ts'`. Never call `npx vitest` directly.
  Specs live next to the component (`*.spec.ts`), `tsconfig.spec.json` pulls in `vitest/globals`.
- `allowScripts` in `package.json` lists the six packages npm >= 11.16 may run install scripts for
  (`esbuild`, `lmdb`, `msgpackr-extract`, `@parcel/watcher`, `fsevents`, `@progress/kendo-licensing`).
  A new dependency with an install script produces an `npm warn allow-scripts` line until it is
  approved with `npm approve-scripts --no-allow-scripts-pin <pkg>`. `fsevents` is macOS-only and only
  shows up as pending on a clean install.
- No `.npmrc`: the lockfile resolves without `legacy-peer-deps`. If `npm install` reports `ERESOLVE`,
  fix the peer conflict instead of restoring the flag.
- The only deprecation `npm install` still prints is `@angular/animations`: peer-required and imported
  at runtime by Kendo 24, it stays until Kendo drops it (same as every other Meshmakers Angular app).
  `@angular/platform-browser-dynamic` was removed (unused since the standalone bootstrap in `main.ts`).
- Expected result of a clean `npm ci` + `npm run build`: no allow-scripts advisory, no other
  deprecation, 0 vulnerabilities, no build warnings.

## Device flow loop guard

`/{tenant}/device/confirm` loads `GET /connect/deviceverification` (tenant-free URL; the tenant comes
from the tenant hint `acr_values=tenant:{tenantId}` the page sends; fallback system
tenant). On 401 it navigates **once** to `/{tenant}/login` with a `loginAttempted=1` marker inside the
`returnUrl`; the login page's "already signed in" shortcut sends an authenticated user straight
back. If the endpoint still answers 401 with the marker present, the page stops and shows
`DEVICE.ERROR_SESSION_REJECTED` (EN/DE) instead of bouncing forever. The consent page has no 401
redirect and `AuthorizeController` strips `prompt=login` and signs out stale sessions, so neither loops.

## Device confirm feedback

`POST /connect/deviceverification` always answers **HTTP 200** with `{ success, errorMessage, error }`
(`OctoDeviceVerificationResponseHandler`; `error` is the OAuth code: `access_denied` = denied by the user
or cross-tenant refused, `invalid_token` = code used/expired/unknown). `DeviceVerificationController` also
returns that shape itself for a code that is not pending any more. `GET` answers 404 for such a code.
"Pending" = the user code token (`principal.GetTokenId()`) still has status `valid`: OpenIddict keeps
authenticating an approved/denied code on the verification endpoint, and a second `SignIn` for it throws
(HTTP 500), so the controller checks the status itself (`IsUserCodePendingAsync`). Never use `Forbid` for
the unknown-code case: the challenge handler needs an authenticated principal and throws.
The page always ends in a visible state: success, denied (`DEVICE.DENIED`), or an error
(`DEVICE.ERROR_CODE_USED`, `ERROR_SESSION_REJECTED`, `ERROR_NO_CONFIRMATION` for a 2xx/unparsable body of
unknown outcome, server text for e.g. cross-tenant). Terminal errors hide the consent dialog; retryable
ones (HTTP 5xx, cross-tenant refusal) show a banner above the buttons. Specs:
`device-confirm.feedback.spec.ts`, `OctoDeviceVerificationResponseHandlerTests`,
`DeviceVerificationFeedbackTests`.

## Angular Project Structure

- `src/app/core/` - Services, interceptors, models
- `src/app/shared/` - Reusable components (`auth-card` = the Deep Sea sign-in card, `theme-toggle`, `external-provider-button`;
  `lcars-panel` / `lcars-header` only for the account pages until AB#8538)
- `src/app/features/` - Feature components (login, logout, consent, device, manage, grants, error, setup)
- `src/styles/` - `styles.scss` (theme, base, focus, reduced motion), `_auth.scss` (sign-in card primitives),
  `_legacy-shim.scss` (temporary), `_provider-brands.scss`

## Theme layer (Deep Sea, AB#8540)

- **Source**: `@meshmakers/octo-theme` (octo-frontend-libraries, AB#8539), the Deep Sea SCSS of Refinery Studio
  published without Angular/Apollo peers. `package.json` pins the public npm release exactly (`3.5.1080`, train
  r3.5.108); raise the pin when the theme changes. `src/styles/styles.scss` does `@use '@meshmakers/octo-theme' as octo;` and
  `@include octo.theme();`: the `--theme-*` tokens for dark (default) and light, the foundation tokens and the Kendo
  bridge tokens. The ClientApp renders no Kendo component, so it imports no Kendo theme (`@progress/kendo-theme-default`
  was removed).
- **Colours**: every colour is a `var(--theme-*)` token (`color-mix(in srgb, var(--theme-accent) 20%, transparent)` for
  alpha). The only fixed colours are the identity-provider brand colours in `src/styles/_provider-brands.scss` and the
  white QR-code surface in the shim. Check (run in `ClientApp/src`):
  `grep -rnE "#[0-9a-fA-F]{3,8}\b|rgba?\(" app styles --include='*.scss'` finds only `styles/_legacy-shim.scss` and
  `styles/_provider-brands.scss`.
- **Dark/light**: dark by default; light under `prefers-color-scheme: light` (unless `<html data-theme="dark">`) and on
  `<html data-theme="light">`. `ThemeService` (`core/services/theme.service.ts`) holds the explicit choice in
  `localStorage['identity-ui.theme']` and writes `data-theme`; without a choice it removes the attribute and the OS
  decides. An inline script in `src/index.html` applies a stored choice before the first paint (no flash); it uses the
  same key (`THEME_STORAGE_KEY`). The theme switch (`shared/components/theme-toggle`) is a radio group system | light |
  dark (`role="radio"`, `aria-checked`, one tab stop, arrow keys, `Home`/`End`; names `COMMON.THEME_SYSTEM|LIGHT|DARK`)
  in the footer of the sign-in card next to the version; "system" removes the stored choice. Spec:
  `theme-toggle.component.spec.ts`.
- **OEM**: `OemService` maps `primaryColor` (hex only) onto `--theme-accent`, `--theme-accent-hover`,
  `--theme-accent-subtle`, `--theme-text-accent`, `--theme-focus-ring` and `--theme-text-on-accent` (chosen by
  luminance), and `accentColor` onto `--theme-accent-2`, inline on `<html>` so they win in both modes. It never writes
  `--octo-mint` / `--neo-cyan`. Mapping test: `oem.service.spec.ts`.
- **Focus and motion**: `:focus-visible` shows a ring on every control in both modes (global outline; the shim's
  controls use `--theme-focus-ring`); under `prefers-reduced-motion: reduce` all transitions and animations are off.
- **Temporary shim**: `src/styles/_legacy-shim.scss` keeps the old `lcars-*` classes, mixins and `--lcars-*` custom
  properties of the pages not restyled yet, mapped onto Deep Sea tokens (no glows, flat radius, sentence case).
  Components use it with `@use '<relative>/styles/legacy-shim' as *;`. Do not add new users; it is deleted with AB#8551
  (Feature AB#8538). New pages use the `--theme-*` tokens directly.
- Spec: `octo-frontend-refinery-studio/docs/concepts/ui-concept-ai-os.md` §6. Wireframe of the sign-in card:
  `docs/wireframes/identity-sign-in-wireframe.html`.

## Fonts (self-hosted, AB#8541)

Montserrat (display), Roboto (UI) and Roboto Mono come from `@meshmakers/octo-theme/fonts/fonts.css` (first entry of
`styles` in `angular.json`; latin and latin-ext, Montserrat 400/500/600/700, Roboto 400/500/700, Roboto Mono 400/500,
`font-display: swap`). The Angular build emits the `.woff2` files with content-hashed names under `media/`, and the
OFL licences from `@meshmakers/octo-theme/fonts/licenses` go to `/licenses` (an `assets` entry), so they are in the
build output and in the image. `index.html` loads nothing from Google (no `fonts.googleapis.com` /
`fonts.gstatic.com`); `font-face.spec.ts` guards the `angular.json` wiring. The package copies the files from `@meshmakers/shared-ui`
`fonts/` at its build (one source); the identity app does not depend on shared-ui and its Angular peers.

Known limitation: `Program.cs` sets `Cache-Control` only for `index.html` (no-store); the hashed `media/` fonts get
no `Cache-Control` and revalidate by ETag (one 304 per font on a repeat visit). Long-lived `immutable` caching needs an
`OnPrepareResponse` change there (server side, follow-up outside AB#8537).

## Sign-in card (AB#8542)

- `shared/components/auth-card` (`<app-auth-card [title]="…">`) is the flat Deep Sea card of every sign-in surface
  (login and tenant discovery, AB#8542; 2FA, LDAP, forgot/reset password, AB#8543; logout, logged-out and error,
  AB#8544): head with the Octo mark, body with the title (`h1`) and the page, foot with version, EN/DE switch and
  theme switch. The language switch sits in the foot so DOM order = visual order; on the login page the keyboard
  order is username → password → remember me → sign in → providers → links → language → theme, and the empty
  username field gets the focus when the form appears unless another field has it (`login.component.focus.spec.ts`). The
  selected language segment uses the solid accent with `--theme-text-on-accent` (like the octo-ui segmented toggle);
  accent text on the subtle tint missed the 4.5:1 target in light mode (`auth-card.component.spec.ts`). Layout per `docs/wireframes/identity-sign-in-wireframe.html` (rev 2, confirmed by Freya; her
  implementation notes are comment 6755454 on AB#8542).
- The default Octo mark is a CSS mask of `assets/images/logo.svg` filled with `--theme-text-accent`, so it keeps its
  contrast in both modes; an OEM `logoUrl` is shown as an `<img>` unchanged.
- Primitives in `src/styles/_auth.scss` (global, so later pages reuse them): `auth-field` + `auth-input`, `auth-check`,
  `auth-btn` (`--primary`, `--secondary`), `auth-spinner`, `auth-divider`, `auth-providers`, `auth-links`,
  `auth-alert` (`--error`, `--warning`, `--success`, `--info`; messages carry `role="alert"`), `auth-loading`,
  `auth-state`, `auth-option-list` / `auth-option` (selection = accent border + `--theme-bg-selected`, keyboard focus =
  focus ring). No glows, scanlines or pulses; radius 2–6 px; mint only on the primary button, links, focus and selection.
  AB#8543 adds `auth-tabs` / `auth-tab` (2FA method switch, `aria-pressed`), `auth-input--code` (one-time codes,
  mono), `auth-field__error` and `a.auth-btn` (link as button).
- Error texts (AB#8543, `core/utils/server-message.ts`): a code the server sends wins (today only HTTP 429 of the
  sign-in rate limit → `COMMON.ERROR_TOO_MANY_ATTEMPTS`), then a known fixed sentence of `AuthApiController` maps to a
  translated text that says what to do next (`TWO_FACTOR_MESSAGES`, `LDAP_MESSAGES`, `FORGOT_PASSWORD_MESSAGES`,
  `RESET_PASSWORD_MESSAGES`), and any unmapped server text is shown unchanged; the page fallback appears only when the
  server sent no text. Text matching is a stopgap until the API sends stable error codes (Known limitation of AB#8537).
  An expired reset token adds "Request new link" to the inline alert; password-rule errors stay in ASP.NET Identity's
  words under a translated heading.
- Logout, logged-out and error page (AB#8544): logout asks to confirm on the card (sign out primary, cancel
  secondary); the logout call, the single-logout iframe and the redirect to `logged-out` are unchanged. The logged-out
  page makes the way back the primary action: "Return to the application" when the logout carried a post-logout
  `returnUri`, otherwise "Sign in again". The error page never shows raw server text in its body: known OAuth codes
  (`OAUTH_ERROR_MESSAGES`, from the resolved error context) and the fixed sentences of the external-login callback
  (`EXTERNAL_LOGIN_ERROR_MESSAGES`) map to one sentence-case explanation, everything else gets `ERROR_PAGE.MSG_GENERIC`;
  raw codes, descriptions and server or exception texts never reach the DOM (no technical-details block: the page
  is unauthenticated). An error id for support (activity id, else request id, else
  the opaque `errorId`, also when its lookup fails) sits in a read-only field with a copy button. The primary action
  goes back to the application when the server resolved its registered ClientUri, otherwise to sign-in
  (`error.component.spec.ts`, `logout.component.spec.ts`). The front-channel `logout/callback` page runs in a hidden
  iframe and keeps its plain text.
- External providers (`shared/components/external-provider-button`): Google ("G" mark, "Sign in with Google" /
  "Über Google anmelden") and Microsoft (four-square logo, "Sign in with Microsoft") in the light and dark variants of
  their brand guidelines; LDAP, parent tenants and every other provider are neutral secondary buttons with icon and the
  server's display name. The DTO carries no provider type, so the brand comes only from an exact name: the scheme name
  after the tenant prefix (`<tenant>:<name>`) or the display name is exactly "Google" / "Microsoft"; anything
  ambiguous stays neutral. A parent tenant whose display name is the server's English fallback `Login via <id>` shows
  the translated `LOGIN.SIGN_IN_VIA_PARENT`; a display name an administrator chose stays. Brand colours only in
  `src/styles/_provider-brands.scss` (`--idp-*`). Spec: `external-provider-button.component.spec.ts`.
- Logic is unchanged: the login keeps its sections and conditions (client info, local form, remember me, divider,
  providers, signed-in, tenant unavailable, quiet parent hand-off as the loading state); tenant discovery keeps its two
  steps and the preselected first organization; only the rate-limit message uses the warning style (`errorTone`).
- Device code page (AB#10983): the user code field is `autocomplete="one-time-code"` with the neutral name/id
  `deviceVerificationCode`, `autocapitalize="off"`, `spellcheck="false"`, `data-1p-ignore`, `data-lpignore="true"`,
  `data-form-type="other"`, so password managers do not fill a saved e-mail address into it (Chrome ignores
  `autocomplete="off"` and took the old name `userCode` for a username). Spec: `device-code.component.spec.ts`.

## i18n

The ClientApp is fully internationalized with **@ngx-translate/core 17** — the same library and
pattern as the meshmakers-app (custom `TranslateLoader` over `HttpClient` in `app.config.ts`, no
`@ngx-translate/http-loader` package). Resources live in `src/assets/i18n/en.json` and `de.json`
(nested `GROUP.KEY` structure, one group per feature, keys **sorted alphabetically**; EN and DE key
sets must stay identical). `LanguageService` (`core/services/language.service.ts`) picks the
initial language: persisted override in `localStorage['identity-ui.language']` → browser language
(prefix match en/de) → `en`; the EN/DE switcher sits in the foot of the sign-in card (`auth-card`;
`lcars-header` on the account pages) and persists the choice. Translations are loaded in the app initializer **before** first render, so
`translate.instant(...)` is safe in every TypeScript code path. Rules:

- Every user-facing string goes through the `translate` pipe (templates) or
  `TranslateService.instant` (TS error/success paths) — never hardcode UI text.
- Backend-provided messages (`result.errorMessage`, `error.error?.message`, scope display
  names/descriptions, provider/client display names, server validation `errors[]`) are rendered
  as-is; client-side keys only serve as fallbacks when the backend sends nothing.
- German is professional Sie-Form; "Ihre Administratorin oder Ihren Administrator"; users read "Organisation" /
  "organization", never "Tenant", on sign-in screens.
- Sentence case in both languages; "…" (one character), never "...".
- `src/app/i18n-key-parity.spec.ts` (runs in `npm test`) fails when `en.json` and `de.json` differ in their key set or
  placeholders, a string is empty or uses "...".
- Never JSON-roundtrip the i18n files with tooling — edit them textually (preserves ordering and
  diffs).

## SPA Version Display

The version label in the dialog footer (`lcars-panel`) comes from
`src/environments/currentVersion.ts`, generated by `src/environments/version.ts`
(runs on npm `postinstall` and explicitly from the MSBuild SPA targets). The
generator prefers the `OCTO_VERSION` environment variable — injected by
`BuildClientApp` / `PublishRunWebpack` in `IdentityServices.csproj` as
`$(OctoServiceVersion)` — and falls back to `package.json` (`0.0.0`) when the
variable is unset or a wildcard NuGet pin (`0.1.*` / `3.4.*`).

`OctoServiceVersion` is fed by the CI Docker build as the
`OCTO_SERVICE_VERSION` build arg carrying `$(Build.BuildNumber)` (see
`azure-pipelines.yml` extraBuildArgs), matching the .NET InformationalVersion.
**Do not use `$(OctoVersion)` for display**: on main/dev/test CI builds
update-build-number.yml deliberately sets it to the floating NuGet pin
`0.1.*`; it is exact only on r-tag builds. When `OctoServiceVersion` is not
provided it falls back to `$(OctoVersion)`, so local DebugL builds show
`v999.0.0`. Never edit `currentVersion.ts` manually.

## API Controllers for Angular SPA

Located in `Controllers/Api/`:
- `AuthApiController` - Login, logout, external providers, cross-tenant auth, cross-tenant auto-login (token-based), tenant switch
- `ConsentApiController` - OAuth consent flow; its device methods drive the OpenIddict end-user verification endpoint (`/connect/deviceverification`, form-encoded) via the SPA's `ConsentApiService`
- `DeviceApiController` - Holds the device-flow DTOs only (the flow itself runs through `/connect/deviceverification`)
- `ManageApiController` - User profile, password, external logins
- `MyIdentifiersApiController` - Self-service verified identifiers (phone/e-mail OTP, certificate) at `{tenantId}/api/manage/identifiers`, plus the preferred outbound channel (`GET`/`PUT .../preferredChannel`); accepts cookie AND bearer schemes
- `GrantsApiController` - OAuth grants management
- `OemApiController` - OEM configuration
- `SetupApiController` - Anonymous initial admin user setup (returns 404 after setup complete)
