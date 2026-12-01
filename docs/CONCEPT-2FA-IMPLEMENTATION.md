---
description: "Background: concept and decisions for two-factor authentication"
background: true
---

# Concept: Two-Factor Authentication (2FA)

## Status: Decisions made - Ready for implementation

## 1. Current state

### What already exists:
- `RtUser.TwoFactorEnabled` flag in the data model
- The login endpoint detects the 2FA requirement and returns `RequiresTwoFactor = true`
- `AddDefaultTokenProviders()` registers the standard ASP.NET Core Identity token providers:
  - Email token provider
  - Phone number token provider
  - Authenticator token provider (TOTP for apps like Google Authenticator)

### What is missing:
1. **No 2FA setup endpoint** - users cannot enable 2FA
2. **No 2FA login endpoint** - after `RequiresTwoFactor = true` there is no way to enter the 2FA code
3. **No Angular UI** for 2FA setup or 2FA login
4. **No recovery codes** - for the case that the authenticator is lost

## 2. Planned architecture

### 2.1 Supported 2FA methods (phase 1)

| Method | Description | Status |
|--------|-------------|--------|
| **TOTP Authenticator** | Google Authenticator, Microsoft Authenticator, etc. | ✅ Phase 1 |
| **Email Code** | Send the code by e-mail (if configured) | ✅ Phase 1 |
| **Recovery Codes** | 10 one-time codes for emergencies | ✅ Phase 1 |
| **Remember Machine** | Skip 2FA for X days | ✅ Phase 1 |
| ~~SMS Code~~ | Send the code by SMS | ❌ Not planned |
| **Enforced 2FA** | 2FA mandatory for certain roles | 📋 Phase 2 |

### 2.2 API endpoints

#### Setup endpoints (ManageApiController)

```
GET  /api/manage/2fa/status
     → { enabled: bool, hasAuthenticator: bool, recoveryCodesLeft: int }

POST /api/manage/2fa/authenticator/setup
     → { sharedKey: string, qrCodeUri: string }

POST /api/manage/2fa/authenticator/verify
     ← { code: string }
     → { success: bool, recoveryCodes: string[] }

POST /api/manage/2fa/disable
     ← { code: string }
     → { success: bool }

POST /api/manage/2fa/recovery-codes/generate
     → { recoveryCodes: string[] }
```

#### Login endpoints (AuthApiController)

```
POST /api/auth/login-2fa
     ← { code: string, rememberMachine: bool }
     → { success: bool, redirectUrl: string }

POST /api/auth/login-recovery
     ← { recoveryCode: string }
     → { success: bool, redirectUrl: string }
```

### 2.3 Angular UI components

```
features/
├── manage/
│   └── two-factor/
│       ├── two-factor-setup.component.ts    # Show QR code, verify code
│       ├── two-factor-status.component.ts   # Enable/disable 2FA
│       └── recovery-codes.component.ts      # Show/generate recovery codes
└── login/
    └── two-factor-login.component.ts        # Enter the 2FA code at login
```

### 2.4 Database changes

The `RtUser` model may need additional fields:

```yaml
# ConstructionKit/System.Identity-1.0.0/types/User.yaml
attributes:
  # Already present:
  - TwoFactorEnabled: bool

  # Possibly new (check whether abstracted by Identity):
  - AuthenticatorKey: string?        # Secret key for TOTP
  - RecoveryCodesHash: string?       # Hashed recovery codes
```

**Question:** Does ASP.NET Core Identity store these fields automatically in separate tables/collections, or do we have to define them explicitly in the model?

## 3. Integration tests for 2FA

### 3.1 Approach 1: Generate real TOTP codes

```csharp
// NuGet: Otp.NET
using OtpNet;

public async Task Login_WithTwoFactor_And_ValidCode_Succeeds()
{
    // 1. Create a user with 2FA
    var user = await CreateTestUserAsync(userName, password: password);

    // 2. Set the authenticator key
    var key = KeyGeneration.GenerateRandomKey(20);
    var base32Key = Base32Encoding.ToString(key);
    await userManager.SetAuthenticationTokenAsync(user,
        "[AspNetUserStore]", "AuthenticatorKey", base32Key);
    await userManager.SetTwoFactorEnabledAsync(user, true);

    // 3. Login (returns RequiresTwoFactor)
    var loginResult = await LoginAsync(userName, password);
    loginResult.RequiresTwoFactor.Should().BeTrue();

    // 4. Generate the TOTP code
    var totp = new Totp(key);
    var code = totp.ComputeTotp();

    // 5. 2FA login
    var result = await Login2faAsync(code);
    result.Success.Should().BeTrue();
}
```

**Advantages:**
- Tests the real flow
- No mocks needed

**Disadvantages:**
- Depends on the Otp.NET NuGet package
- Time-dependent (TOTP codes are valid for only 30 seconds)

### 3.2 Approach 2: Test token provider

```csharp
// In CustomWebApplicationFactory
services.Configure<IdentityOptions>(options =>
{
    options.Tokens.AuthenticatorTokenProvider = "TestAuthenticator";
});
services.AddTransient<IUserTwoFactorTokenProvider<RtUser>, TestTwoFactorTokenProvider>();

public class TestTwoFactorTokenProvider : IUserTwoFactorTokenProvider<RtUser>
{
    public const string ValidTestCode = "123456";

    public Task<bool> ValidateAsync(string purpose, string token,
        UserManager<RtUser> manager, RtUser user)
    {
        return Task.FromResult(token == ValidTestCode);
    }

    public Task<string> GenerateAsync(string purpose,
        UserManager<RtUser> manager, RtUser user)
    {
        return Task.FromResult(ValidTestCode);
    }

    public Task<bool> CanGenerateTwoFactorTokenAsync(
        UserManager<RtUser> manager, RtUser user)
    {
        return Task.FromResult(true);
    }
}
```

**Advantages:**
- Easy to test (the code is always "123456")
- No external dependency

**Disadvantages:**
- Does not test the real TOTP algorithm
- Must be configured carefully

### 3.3 Chosen approach: Option C (combined) ✅

**Unit tests with the test token provider:**
```csharp
// Fast tests with a fixed code
[Fact]
public async Task TwoFactorLogin_WithTestCode_Succeeds()
{
    // The test token provider always accepts "123456"
    var result = await Login2faAsync("123456");
    result.Success.Should().BeTrue();
}
```

**Integration tests with real TOTP codes:**
```csharp
// Realistic E2E tests
[Fact]
public async Task TwoFactorLogin_WithRealTOTP_Succeeds()
{
    // A real TOTP code is generated
    var totp = new Totp(authenticatorKey);
    var code = totp.ComputeTotp();

    var result = await Login2faAsync(code);
    result.Success.Should().BeTrue();
}
```

**Configuration in CustomWebApplicationFactory:**
```csharp
// For unit tests: register the test token provider
services.Configure<IdentityOptions>(options =>
{
    options.Tokens.AuthenticatorTokenProvider = "TestAuthenticator";
});
services.AddTransient<IUserTwoFactorTokenProvider<RtUser>, TestTwoFactorTokenProvider>();

// For integration tests: use the standard provider (default)
```

## 4. Decisions made

### Decision 1: 2FA methods ✅
- [x] **TOTP Authenticator** (Google Authenticator, Microsoft Authenticator, etc.)
- [x] **Email-based codes** (if the e-mail service is configured)
- [ ] ~~SMS-based codes~~ (not in phase 1)
- [x] **Recovery codes** (10 of them, single use)

### Decision 2: "Remember this machine" ✅
- **Yes**, will be implemented
- 2FA is skipped on this device for a configurable time (e.g. 30 days)
- Requires an additional cookie (`2fa_remember`)

### Decision 3: Recovery codes ✅
- **10 codes** are generated
- **Single use** - after use the code is invalidated
- The user can generate new codes (all old ones become invalid)

### Decision 4: Enforced 2FA
- **Phase 2** - implemented in the second implementation round
- Then: configurable per role (e.g. admins must have 2FA)

### Decision 5: Test strategy ✅
- **Option C: both approaches**
- Unit tests: test token provider for fast, isolated tests
- Integration tests: real TOTP codes with `Otp.NET` for E2E tests

### Decision 6: Angular UI design ✅
- **LCARS design** for all 2FA components
- **QR code with the Octo logo** (Meshmakers logo) in the middle
- Uses QRCoder with a logo overlay

## 5. Implementation phases

### Phase 1.1: Backend API - TOTP authenticator
1. `GET /api/manage/2fa/status` - query the 2FA status
2. `POST /api/manage/2fa/authenticator/setup` - generate the QR code (with the Octo logo)
3. `POST /api/manage/2fa/authenticator/verify` - verify the code & enable 2FA
4. `POST /api/manage/2fa/disable` - disable 2FA
5. `POST /api/auth/login-2fa` - 2FA login with a TOTP code
6. `POST /api/auth/login-2fa-email` - 2FA login with an e-mail code

### Phase 1.2: Backend API - Recovery & Remember
1. `POST /api/manage/2fa/recovery-codes/generate` - generate recovery codes
2. `POST /api/auth/login-recovery` - login with a recovery code
3. "Remember this machine" cookie handling in the 2FA login

### Phase 1.3: Angular UI
1. `TwoFactorStatusComponent` - enable/disable 2FA in the profile
2. `AuthenticatorSetupComponent` - show the QR code with the Octo logo
3. `TwoFactorLoginComponent` - enter the 2FA code at login
4. `RecoveryCodesComponent` - show/generate recovery codes
5. LCARS styling for all components

### Phase 1.4: Tests
1. Unit tests with the test token provider (fixed code "123456")
2. Integration tests with real TOTP codes (`Otp.NET`)
3. Tests for recovery codes and remember machine

### Phase 2: Extensions (later round)
1. Enforced 2FA for certain roles
2. Admin UI for managing 2FA of other users
3. 2FA audit logging

## 6. QR code with the Octo logo

### Technical implementation

```csharp
// Generate a QR code with a logo
using QRCoder;
using System.Drawing;

public byte[] GenerateQrCodeWithLogo(string otpAuthUri, byte[] logoImage)
{
    using var qrGenerator = new QRCodeGenerator();
    var qrCodeData = qrGenerator.CreateQrCode(otpAuthUri, QRCodeGenerator.ECCLevel.H);

    using var qrCode = new QRCode(qrCodeData);

    // Embed the logo in the middle
    using var logo = Image.FromStream(new MemoryStream(logoImage));
    var qrImage = qrCode.GetGraphic(
        pixelsPerModule: 10,
        darkColor: Color.FromArgb(0x07, 0x17, 0x2b),  // Deep Sea (LCARS Background)
        lightColor: Color.White,
        icon: logo,
        iconSizePercent: 15,  // The logo takes up 15% of the QR code size
        iconBorderWidth: 2
    );

    using var ms = new MemoryStream();
    qrImage.Save(ms, System.Drawing.Imaging.ImageFormat.Png);
    return ms.ToArray();
}
```

### Logo requirements
- **Format:** PNG with transparency
- **Size:** At least 100x100 pixels for good quality
- **Location:** `wwwroot/images/octo-logo.png` or as an embedded resource
- **ECC level H:** High error correction (30%), makes a logo in the middle possible

### Angular display

```html
<!-- LCARS-styled QR Code Display -->
<div class="lcars-panel lcars-panel--accent">
  <div class="lcars-header">Authenticator Setup</div>
  <div class="qr-code-container">
    <img [src]="qrCodeDataUrl" alt="Scan with authenticator app" />
  </div>
  <div class="manual-key">
    <span class="label">Manual Key:</span>
    <code class="lcars-code">{{ sharedKey }}</code>
  </div>
</div>
```

## 7. Dependencies

| Package | Purpose | Version |
|---------|---------|---------|
| `Otp.NET` | TOTP code generation for tests | 1.3.0+ |
| `QRCoder` | QR code generation with logo support | 1.4.3+ |
| `System.Drawing.Common` | Image processing for the QR code | 8.0+ |

## 8. Security considerations

1. **Authenticator key storage:** The secret key must be stored securely (encrypted)
2. **Rate limiting:** Protection against brute force on 2FA codes
3. **Recovery codes:** Should be shown only once, then stored hashed
4. **Session handling:** The 2FA state must be transferred securely between login and 2FA verification
