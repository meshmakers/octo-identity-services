using System.Net;
using FluentAssertions;
using IdentityServices.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
/// GET {tenantId}/v1/users/{userName} answers 404 for every unknown user, whatever the form of the identifier.
/// </summary>
public class UsersGetUnknownUserTests : IntegrationTestBase
{
    private const string UnknownObjectId = "6b06f6b5913d9a78531effff";

    public UsersGetUnknownUserTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    [Theory]
    [InlineData("nobody-ever")]
    [InlineData("nobody-ever@example.com")]
    [InlineData(UnknownObjectId)]
    public async Task Get_UnknownUser_ReturnsNotFound(string identifier)
    {
        var uniqueIdentifier = identifier == UnknownObjectId ? identifier : $"{Guid.NewGuid():N}-{identifier}";

        var requestUrl = TenantApiUrl($"users/{Uri.EscapeDataString(uniqueIdentifier)}");

        var response = await Client.GetAsync(requestUrl, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Theory]
    [InlineData("roles", "nobody-ever")]
    [InlineData("roles", "nobody-ever@example.com")]
    [InlineData("roles", UnknownObjectId)]
    [InlineData("directRoles", "nobody-ever")]
    [InlineData("directRoles", "nobody-ever@example.com")]
    [InlineData("directRoles", UnknownObjectId)]
    public async Task GetRoles_UnknownUser_ReturnsNotFound(string rolesPath, string identifier)
    {
        var uniqueIdentifier = identifier == UnknownObjectId ? identifier : $"{Guid.NewGuid():N}-{identifier}";

        var response = await Client.GetAsync(
            TenantApiUrl($"users/{Uri.EscapeDataString(uniqueIdentifier)}/{rolesPath}"),
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Get_UserMergedAway_ReturnsNotFound()
    {
        var targetUserName = $"merge-target-{Guid.NewGuid():N}";
        var sourceUserName = $"merge-source-{Guid.NewGuid():N}";
        await CreateTestUserAsync(targetUserName);
        await CreateTestUserAsync(sourceUserName);
        var mergeResponse = await PostAsync(TenantApiUrl($"users/{targetUserName}/merge"), new { sourceUserName });
        mergeResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var response = await Client.GetAsync(TenantApiUrl($"users/{sourceUserName}"), TestContext.Current.CancellationToken);
        var rolesResponse = await Client.GetAsync(TenantApiUrl($"users/{sourceUserName}/roles"),
            TestContext.Current.CancellationToken);
        var directRolesResponse = await Client.GetAsync(TenantApiUrl($"users/{sourceUserName}/directRoles"),
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        rolesResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
        directRolesResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Get_ExistingUser_ReturnsOkByNameAndById()
    {
        var userName = $"existing-{Guid.NewGuid():N}";
        var existingUser = await CreateTestUserAsync(userName);

        var byNameResponse = await Client.GetAsync(TenantApiUrl($"users/{userName}"), TestContext.Current.CancellationToken);
        var byIdResponse = await Client.GetAsync(TenantApiUrl($"users/{existingUser.RtId}"), TestContext.Current.CancellationToken);

        byNameResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        byIdResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("nobody-ever")]
    [InlineData("nobody-ever@example.com")]
    [InlineData("")]
    public async Task UserManagerFindById_IdentifierThatIsNoObjectId_ReturnsNull(string identifier)
    {
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();

        var foundUser = await userManager.FindByIdAsync(identifier);

        foundUser.Should().BeNull();
    }
}
