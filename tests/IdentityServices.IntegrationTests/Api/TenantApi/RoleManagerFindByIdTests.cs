using FluentAssertions;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Communication.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
/// RoleManager.FindByIdAsync answers null for every id that names no role, whatever its form.
/// </summary>
public class RoleManagerFindByIdTests : IntegrationTestBase
{
    public RoleManagerFindByIdTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    [Theory]
    [InlineData("nobody-ever")]
    [InlineData("UserManagement")]
    [InlineData("6b06f6b5913d9a78531effff")]
    [InlineData("")]
    public async Task FindById_IdThatNamesNoRole_ReturnsNull(string roleIdentifier)
    {
        using var scope = CreateScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();

        var foundRole = await roleManager.FindByIdAsync(roleIdentifier);

        foundRole.Should().BeNull();
    }

    [Fact]
    public async Task FindById_ExistingRole_ReturnsRole()
    {
        using var scope = CreateScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
        var existingRole = await roleManager.FindByNameAsync(CommonConstants.UserManagementRole);
        existingRole.Should().NotBeNull();

        var foundRole = await roleManager.FindByIdAsync(existingRole!.RtId.ToString());

        foundRole.Should().NotBeNull();
        foundRole!.Name.Should().Be(existingRole.Name);
    }
}
