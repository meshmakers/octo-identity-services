using System.Net;
using System.Net.Http.Json;
using FluentAssertions;
using IdentityServices.IntegrationTests.Infrastructure;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

public class EmailDomainGroupRulesCreateTests : IntegrationTestBase
{
    private const string TenantOwnersGroupRtId = "660000000000000000000040";

    public EmailDomainGroupRulesCreateTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    [Theory]
    [InlineData("emailDomainGroupRules")]
    [InlineData("emailDomainGroupRules/")]
    public async Task Create_Returns201_WithLocationOfTheStoredRule(string collectionPath)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        // A group without roles (AB#10121: a group whose built-in roles the caller does not hold is refused, see below).
        // AB#9904: the target group must exist.
        var targetGroupRtId = await CreateGroupWithoutRolesAsync();
        var rule = new EmailDomainGroupRuleDto
        {
            EmailDomainPattern = $"create-{Guid.NewGuid():N}.example",
            TargetGroupRtId = targetGroupRtId,
            Description = "created by EmailDomainGroupRulesCreateTests"
        };

        var createResponse = await Client.PostAsJsonAsync(TenantApiUrl(collectionPath), rule, cancellationToken);
        var createBody = await createResponse.Content.ReadAsStringAsync(cancellationToken);

        createResponse.StatusCode.Should().Be(HttpStatusCode.Created, createBody);
        var created = await createResponse.Content.ReadFromJsonAsync<EmailDomainGroupRuleDto>(cancellationToken);
        created!.RtId.Should().NotBeNull();
        created.EmailDomainPattern.Should().Be(rule.EmailDomainPattern);

        var location = createResponse.Headers.Location;
        location.Should().NotBeNull();
        location!.ToString().Should().EndWithEquivalentOf($"{TenantApiUrl("emailDomainGroupRules")}/{created.RtId}");

        var readBack = await Client.GetFromJsonAsync<EmailDomainGroupRuleDto>(location, cancellationToken);
        readBack!.RtId.Should().Be(created.RtId);
        readBack.EmailDomainPattern.Should().Be(rule.EmailDomainPattern);
        readBack.TargetGroupRtId.Should().Be(targetGroupRtId);

        await Client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{created.RtId}"), cancellationToken);
    }

    /// <summary>
    ///     AB#10121 (found on test-2 by AB#9047): a rule into TenantOwners would hand its built-in roles to every new user of the
    ///     domain; a caller who does not hold them is refused like a direct <c>Group.AddMember</c>, and nothing is stored.
    /// </summary>
    [Fact]
    public async Task Create_IntoTenantOwners_ByACallerWithoutItsRoles_Is403_RoleNotHeld_AndStoresNothing()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pattern = $"owners-{Guid.NewGuid():N}.example";

        var response = await Client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = pattern, TargetGroupRtId = TenantOwnersGroupRtId },
            cancellationToken);

        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden, body);
        body.Should().Contain("role-not-held");
        var all = await Client.GetFromJsonAsync<EmailDomainGroupRulesResult>(TenantApiUrl("emailDomainGroupRules"),
            cancellationToken);
        all!.EmailDomainGroupRules.Should().NotContain(r => r.EmailDomainPattern == pattern);
    }

    private async Task<string> CreateGroupWithoutRolesAsync()
    {
        using var scope = CreateScope();
        var name = $"rulegrp-{Guid.NewGuid():N}"[..20];
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await scope.ServiceProvider.GetRequiredService<IGroupStore>().StoreAsync(group);
        return group.RtId.ToString();
    }
}
