using System.Net;
using System.Net.Http.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using IdentityServices.IntegrationTests.Persistence;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Auth;

/// <summary>
///     AB#10450 — invariant: a shadow user's e-mail counts as confirmed only when the home-tenant user's e-mail is
///     confirmed; e-mail domain group rules apply to a cross-tenant first login only then.
/// </summary>
/// <remarks>
///     The home tenant is the factory's system tenant. Each test creates a child tenant with an enabled,
///     self-registering Octo tenant provider for it (default group set) and an e-mail domain rule
///     <c>&lt;domain&gt; → rule group</c>. A home user signs in on the child with the home password
///     (<c>/child/api/auth/login</c>); the shadow user and its group memberships are then read from the child's database.
/// </remarks>
public class CrossTenantShadowUserEmailConfirmationTests : IntegrationTestBase
{
    public CrossTenantShadowUserEmailConfirmationTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    private string HomeTenantId => NormalizedSystemTenantId;

    /// <summary>
    ///     Abuse case (acceptance criterion 1): an outsider registered in the home tenant with
    ///     <c>victim@&lt;domain&gt;</c>, never confirmed, logs into the child through the self-registering Octo tenant
    ///     provider. The shadow user stays unconfirmed and joins no rule target; the provider's default group applies.
    /// </summary>
    [Fact]
    public async Task UnconfirmedHomeEmail_ShadowUserIsUnconfirmed_AndJoinsNoRuleTarget_ButTheDefaultGroup()
    {
        var ct = TestContext.Current.CancellationToken;
        var child = await CreateChildWithRuleAsync();
        var userName = $"xtmail_uv_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, $"victim_{Guid.NewGuid():N}@{child.Domain}", emailConfirmed: false);

        var login = await PasswordLoginAsync(CreateCookieClient(), child.TenantId, userName, ct);

        login.Success.Should().BeTrue("the login itself is not refused: {0}", login.ErrorMessage);
        var shadow = await FindShadowUserAsync(child.TenantId, userName);
        shadow.EmailConfirmed.Should().BeFalse("the home user's e-mail is not confirmed");
        (await MemberIdsAsync(child.TenantId, child.RuleGroupId)).Should().NotContain(shadow.RtId.ToString(),
            "an unconfirmed e-mail never makes a user join an e-mail domain rule target");
        (await MemberIdsAsync(child.TenantId, child.DefaultGroupId)).Should().Contain(shadow.RtId.ToString(),
            "the provider's default group is no e-mail decision");
    }

    /// <summary>Regression (acceptance criterion 2): a confirmed home e-mail of the rule's domain still joins the rule target.</summary>
    [Fact]
    public async Task ConfirmedHomeEmail_ShadowUserIsConfirmed_AndJoinsTheRuleTarget()
    {
        var ct = TestContext.Current.CancellationToken;
        var child = await CreateChildWithRuleAsync();
        var userName = $"xtmail_vf_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, $"person_{Guid.NewGuid():N}@{child.Domain}", emailConfirmed: true);

        var login = await PasswordLoginAsync(CreateCookieClient(), child.TenantId, userName, ct);

        login.Success.Should().BeTrue(login.ErrorMessage);
        var shadow = await FindShadowUserAsync(child.TenantId, userName);
        shadow.EmailConfirmed.Should().BeTrue();
        (await MemberIdsAsync(child.TenantId, child.RuleGroupId)).Should().Contain(shadow.RtId.ToString());
        (await MemberIdsAsync(child.TenantId, child.DefaultGroupId)).Should().Contain(shadow.RtId.ToString());
    }

    /// <summary>
    ///     The confirmation is synced on every later login like the address: once the home user confirms its e-mail, the
    ///     shadow user is confirmed too. Rule groups are a first-login decision and are not granted afterwards.
    /// </summary>
    [Fact]
    public async Task HomeEmailConfirmedLater_IsSyncedOnTheNextLogin()
    {
        var ct = TestContext.Current.CancellationToken;
        var child = await CreateChildWithRuleAsync();
        var userName = $"xtmail_sync_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, $"later_{Guid.NewGuid():N}@{child.Domain}", emailConfirmed: false);
        (await PasswordLoginAsync(CreateCookieClient(), child.TenantId, userName, ct)).Success.Should().BeTrue();
        (await FindShadowUserAsync(child.TenantId, userName)).EmailConfirmed.Should().BeFalse();

        await SetHomeEmailConfirmedAsync(userName, true);
        (await PasswordLoginAsync(CreateCookieClient(), child.TenantId, userName, ct)).Success.Should().BeTrue();

        var shadow = await FindShadowUserAsync(child.TenantId, userName);
        shadow.EmailConfirmed.Should().BeTrue("the confirmation follows the home user's on every login");
        (await MemberIdsAsync(child.TenantId, child.RuleGroupId)).Should().NotContain(shadow.RtId.ToString(),
            "e-mail domain rules apply on the first login only");
    }

    /// <summary>
    ///     Acceptance criterion 3, second factor: the cross-tenant challenge offers the e-mail code only for a confirmed
    ///     e-mail of the SOURCE (home) user (<see cref="CrossTenantSecondFactorVerifier" /> reads
    ///     <c>IsEmailConfirmedAsync</c> of the source user, never of the shadow user). After the authenticator code the
    ///     shadow user is created unconfirmed and joins no rule target — the 2FA path takes the same flag.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TwoFactorHomeUser_EmailCodeIsOfferedOnlyForAConfirmedEmail_AndTheShadowUserFollows(
        bool emailConfirmed)
    {
        var ct = TestContext.Current.CancellationToken;
        var child = await CreateChildWithRuleAsync();
        var userName = $"xtmail_2fa_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, $"mfa_{Guid.NewGuid():N}@{child.Domain}", emailConfirmed: emailConfirmed);
        var homeSession = (await LoginAndGetAuthenticatedClientAsync(userName, DefaultPassword, ct))!;
        var totp = await EnableAuthenticatorAsync(homeSession, ct);

        var browser = CreateCookieClient();
        var login = await PasswordLoginAsync(browser, child.TenantId, userName, ct);

        login.RequiresTwoFactor.Should().BeTrue();
        login.CanUseTotpAuthenticator.Should().BeTrue();
        login.CanUseEmailCode.Should().Be(emailConfirmed, "the e-mail code is offered only for a confirmed home e-mail");

        var response = await browser.PostAsJsonAsync(AuthApiUrl("login-2fa", child.TenantId),
            new TwoFactorLoginRequestDto { Code = totp.ComputeTotp() }, ct);
        (await response.Content.ReadFromJsonAsync<TwoFactorLoginResultDto>(ct))!.Success.Should().BeTrue();

        var shadow = await FindShadowUserAsync(child.TenantId, userName);
        shadow.EmailConfirmed.Should().Be(emailConfirmed);
        (await MemberIdsAsync(child.TenantId, child.RuleGroupId)).Contains(shadow.RtId.ToString()).Should()
            .Be(emailConfirmed);
    }

    #region Helpers

    private sealed record ChildTenant(string TenantId, string Domain, OctoObjectId DefaultGroupId,
        OctoObjectId RuleGroupId);

    private async Task<LoginResultDto> PasswordLoginAsync(HttpClient browser, string tenantId, string userName,
        CancellationToken ct)
    {
        var response = await browser.PostAsJsonAsync(AuthApiUrl("login", tenantId),
            new LoginRequestDto { Username = userName, Password = DefaultPassword }, ct);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        return (await response.Content.ReadFromJsonAsync<LoginResultDto>(ct))!;
    }

    private static async Task<Totp> EnableAuthenticatorAsync(HttpClient session, CancellationToken ct)
    {
        var setupResponse = await session.PostAsync(ManageApiUrl("2fa/authenticator/setup"), null, ct);
        setupResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        var setup = (await setupResponse.Content.ReadFromJsonAsync<AuthenticatorSetupDto>(ct))!;
        var totp = new Totp(Base32Encoding.ToBytes(setup.SharedKey.Replace(" ", string.Empty).ToUpperInvariant()));
        var verify = await session.PostAsJsonAsync(ManageApiUrl("2fa/authenticator/verify"),
            new { Code = totp.ComputeTotp() }, ct);
        verify.StatusCode.Should().Be(HttpStatusCode.OK);
        return totp;
    }

    private async Task SetHomeEmailConfirmedAsync(string userName, bool confirmed)
    {
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<RtUser>>();
        var stored = (await userManager.FindByNameAsync(userName))!;
        stored.EmailConfirmed = confirmed;
        (await userManager.UpdateAsync(stored)).Succeeded.Should().BeTrue();
    }

    /// <summary>
    ///     A child of the home tenant with an enabled, self-registering Octo tenant provider for it (default group set) and
    ///     an e-mail domain rule of its own domain → rule group.
    /// </summary>
    private async Task<ChildTenant> CreateChildWithRuleAsync()
    {
        var childTenantId = $"xtmail{Guid.NewGuid():N}"[..20];
        var domain = $"{childTenantId}.example.com";
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        var childRepo = (await systemContext.TryFindTenantRepositoryAsync(childTenantId))!;
        var defaultGroupId = OctoObjectId.GenerateNewId();
        var ruleGroupId = OctoObjectId.GenerateNewId();
        using (var session = await childRepo.GetSessionAsync())
        {
            session.StartTransaction();
            foreach (var (id, name) in new[] { (defaultGroupId, "xtmail-default"), (ruleGroupId, "xtmail-rule") })
            {
                await childRepo.InsertOneRtEntityAsync(session, new RtGroup
                {
                    RtId = id, GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
                });
            }

            await childRepo.InsertOneRtEntityAsync(session, new RtEmailDomainGroupRule
            {
                RtId = OctoObjectId.GenerateNewId(), EmailDomainPattern = domain,
                TargetGroupRtId = ruleGroupId.ToString()
            });
            await childRepo.InsertOneRtEntityAsync(session, new RtOctoTenantIdentityProvider
            {
                RtId = OctoObjectId.GenerateNewId(),
                Name = $"ParentTenant_{HomeTenantId}",
                DisplayName = $"Login via {HomeTenantId}",
                IsEnabled = true,
                AllowSelfRegistration = true,
                ParentTenantId = HomeTenantId,
                DefaultGroupRtId = defaultGroupId.ToString()
            });
            await session.CommitTransactionAsync();
        }

        await WaitUntilRegistryKnowsAsync(childTenantId);
        return new ChildTenant(childTenantId, domain, defaultGroupId, ruleGroupId);
    }

    /// <summary>The cached tenant registry sees a new tenant only after its miss-refresh interval (see CrossTenantSecondFactorTests).</summary>
    private async Task WaitUntilRegistryKnowsAsync(string tenantId)
    {
        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.GetRequiredService<ITenantRegistry>().TryGetRepositoryAsync(tenantId) != null)
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new InvalidOperationException($"Tenant '{tenantId}' did not appear in the tenant registry");
    }

    private async Task<ITenantRepository> ChildRepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    private async Task<RtUser> FindShadowUserAsync(string childTenantId, string homeUserName)
    {
        var repo = await ChildRepositoryAsync(childTenantId);
        var shadowName = CrossTenantShadowUserName.Build(HomeTenantId, homeUserName);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var result = await repo.GetRtEntitiesByTypeAsync<RtUser>(session,
            RtEntityQueryOptions.Create().FieldEquals(nameof(RtUser.NormalizedUserName), shadowName.ToUpperInvariant()));
        await session.CommitTransactionAsync();
        result.Items.Should().ContainSingle("the login created the shadow user '{0}'", shadowName);
        return result.Items.Single();
    }

    private async Task<IReadOnlyList<string>> MemberIdsAsync(string childTenantId, OctoObjectId groupId)
        => await new GroupStore(new FixedTenantResolver(await ChildRepositoryAsync(childTenantId)))
            .GetMemberUserIdsAsync(groupId);

    #endregion
}
