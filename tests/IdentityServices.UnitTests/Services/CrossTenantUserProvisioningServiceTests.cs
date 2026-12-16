using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Engine.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Services;

public class CrossTenantUserProvisioningServiceTests
{
    private readonly UserManager<RtUser> _userManager;
    private readonly IExternalTenantUserMappingStore _mappingStore;
    private readonly IMultiTenancyResolverService _multiTenancyResolver;
    private readonly CrossTenantUserProvisioningService _sut;

    public CrossTenantUserProvisioningServiceTests()
    {
        var userStore = Substitute.For<IUserStore<RtUser>>();
        _userManager = Substitute.For<UserManager<RtUser>>(
            userStore,
            Substitute.For<Microsoft.Extensions.Options.IOptions<IdentityOptions>>(),
            Substitute.For<IPasswordHasher<RtUser>>(),
            Array.Empty<IUserValidator<RtUser>>(),
            Array.Empty<IPasswordValidator<RtUser>>(),
            Substitute.For<ILookupNormalizer>(),
            Substitute.For<IdentityErrorDescriber>(),
            Substitute.For<IServiceProvider>(),
            Substitute.For<ILogger<UserManager<RtUser>>>());

        _mappingStore = Substitute.For<IExternalTenantUserMappingStore>();
        _multiTenancyResolver = Substitute.For<IMultiTenancyResolverService>();
        var logger = Substitute.For<ILogger<CrossTenantUserProvisioningService>>();

        _sut = new CrossTenantUserProvisioningService(
            _userManager,
            _mappingStore,
            _multiTenancyResolver,
            _registry,
            logger);
    }

    private readonly RegisteredTenantsShadowUserChainResolver _registry =
        new("octosystem", "meshmakers", "karlplus", "other", "foo");

    #region FindOrCreateCrossTenantUserAsync - Existing User

    [Fact]
    public async Task FindOrCreate_WithExistingUser_ReturnsExistingUser()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult();
        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "Admin",
            LastName = "User",
            Email = "admin@test.com"
        };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns(existingUser);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);

        // Act
        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        result.Should().NotBeNull();
        result!.UserName.Should().Be("xt_octosystem_admin@test.com");
        await _userManager.DidNotReceive().CreateAsync(Arg.Any<RtUser>());
    }

    [Fact]
    public async Task FindOrCreate_WithExistingUser_SyncsProfileFields()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult(
            firstName: "UpdatedFirst",
            lastName: "UpdatedLast",
            email: "updated@test.com");

        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "OldFirst",
            LastName = "OldLast",
            Email = "old@test.com"
        };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns(existingUser);
        _userManager.UpdateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);

        // Act
        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        result.Should().NotBeNull();
        result!.FirstName.Should().Be("UpdatedFirst");
        result.LastName.Should().Be("UpdatedLast");
        result.Email.Should().Be("updated@test.com");
        await _userManager.Received(1).UpdateAsync(existingUser);
    }

    [Fact]
    public async Task FindOrCreate_WithExistingUserAndMapping_DoesNotMaterialiseMappedRoles()
    {
        // AB#5708: mapping roles are resolved at token time; copying them onto the user froze a
        // snapshot that a later removal from the mapping could never take away again.
        var crossTenantResult = CreateCrossTenantResult();
        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "Admin",
            LastName = "User",
            Email = "admin@test.com"
        };

        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = "octosystem",
            SourceUserId = "source-user-id",
            SourceUserName = "admin@test.com",
            MappedRoleIds = new Meshmakers.Octo.Runtime.Contracts.RepositoryEntities.AttributeStringValueList(
                [OctoObjectId.GenerateNewId().ToString()])
        };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns(existingUser);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns(mapping);

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        result.Should().BeSameAs(existingUser);
        await _userManager.DidNotReceive().AddToRoleAsync(Arg.Any<RtUser>(), Arg.Any<string>());
        await _userManager.DidNotReceive().RemoveFromRoleAsync(Arg.Any<RtUser>(), Arg.Any<string>());
    }

    [Fact]
    public async Task FindOrCreate_TenantSwitchFromParent_ReusesShadowUserOfPasswordLogin()
    {
        // Password login unwound to the home tenant and created xt_meshmakers_gerald; the tenant switch
        // from karlplus arrives as karlplus' shadow user and must not mint xt_karlplus_xt_meshmakers_gerald.
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "karlplus", sourceUserName: "xt_meshmakers_gerald");
        var homeShadow = CreateShadowUser("xt_meshmakers_gerald");

        _userManager.FindByNameAsync("xt_karlplus_xt_meshmakers_gerald").Returns((RtUser?)null);
        SetupTenantRepository(homeShadow);
        _userManager.UpdateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "handelsdemo");

        result.Should().BeSameAs(homeShadow);
        await _userManager.DidNotReceive().CreateAsync(Arg.Any<RtUser>());
    }

    [Fact]
    public async Task FindOrCreate_PasswordLogin_ReusesShadowUserOfTenantSwitch()
    {
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "meshmakers", sourceUserName: "gerald");
        var switchShadow = CreateShadowUser("xt_karlplus_xt_meshmakers_gerald");

        _userManager.FindByNameAsync("xt_meshmakers_gerald").Returns((RtUser?)null);
        SetupTenantRepository(switchShadow);
        _userManager.UpdateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "handelsdemo");

        result.Should().BeSameAs(switchShadow);
        await _userManager.DidNotReceive().CreateAsync(Arg.Any<RtUser>());
    }

    [Fact]
    public async Task FindCrossTenantUser_ExactNameExists_WinsOverEquivalentShadowUsers()
    {
        // Legacy duplicates stay stable: each login path keeps the shadow user it created.
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "karlplus", sourceUserName: "xt_meshmakers_gerald");
        var exact = CreateShadowUser("xt_karlplus_xt_meshmakers_gerald");
        _userManager.FindByNameAsync("xt_karlplus_xt_meshmakers_gerald").Returns(exact);
        SetupTenantRepository(CreateShadowUser("xt_meshmakers_gerald"));

        var result = await _sut.FindCrossTenantUserAsync(crossTenantResult);

        result.Should().BeSameAs(exact);
    }

    [Fact]
    public async Task FindCrossTenantUser_SeveralEquivalentShadowUsers_PicksShortestChain()
    {
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "other", sourceUserName: "xt_meshmakers_gerald");
        var nested = CreateShadowUser("xt_karlplus_xt_meshmakers_gerald");
        var home = CreateShadowUser("xt_meshmakers_gerald");
        _userManager.FindByNameAsync(Arg.Any<string>()).Returns((RtUser?)null);
        SetupTenantRepository(nested, home);

        var result = await _sut.FindCrossTenantUserAsync(crossTenantResult);

        result.Should().BeSameAs(home);
    }

    [Fact]
    public async Task FindCrossTenantUser_CandidateWithPassword_IsNotTreatedAsShadowUser()
    {
        // A local account wearing an xt_ name (it has a password) must never be handed to the person.
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "meshmakers", sourceUserName: "gerald");
        var impostor = CreateShadowUser("xt_karlplus_xt_meshmakers_gerald");
        impostor.PasswordHash = "hash";
        _userManager.FindByNameAsync(Arg.Any<string>()).Returns((RtUser?)null);
        SetupTenantRepository(impostor);

        var result = await _sut.FindCrossTenantUserAsync(crossTenantResult);

        result.Should().BeNull();
    }

    [Fact]
    public async Task FindCrossTenantUser_SuffixMatchOfOtherIdentity_IsIgnored()
    {
        // xt_foo_bar_xt_meshmakers_gerald ends like the root shadow name but unwinds to (foo, bar_xt_…).
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "meshmakers", sourceUserName: "gerald");
        _userManager.FindByNameAsync(Arg.Any<string>()).Returns((RtUser?)null);
        SetupTenantRepository(CreateShadowUser("xt_foo_bar_xt_meshmakers_gerald"));

        var result = await _sut.FindCrossTenantUserAsync(crossTenantResult);

        result.Should().BeNull();
    }

    [Fact]
    public async Task FindCrossTenantUser_UnderscoreTenantShadowEndingLikeRoot_IsIgnored()
    {
        // AB#5708 review: an ordinary user "meshmakers_gerald" of tenant "evil_xt" has the shadow user
        // xt_evil_xt_meshmakers_gerald, whose naive split unwinds to gerald@meshmakers. It must never be
        // handed to gerald — nor gerald's shadow user to it.
        _registry.Register("evil_xt");
        var crossTenantResult = CreateCrossTenantResult(
            sourceTenantId: "meshmakers", sourceUserName: "gerald");
        _userManager.FindByNameAsync(Arg.Any<string>()).Returns((RtUser?)null);
        SetupTenantRepository(CreateShadowUser("xt_evil_xt_meshmakers_gerald"));

        var result = await _sut.FindCrossTenantUserAsync(crossTenantResult);

        result.Should().BeNull();
    }

    [Fact]
    public async Task IsExplicitlyProvisioned_MappingForTheBoundHomeIdentity_CountsForAParentShadowSource()
    {
        var parentShadowLogin = CreateCrossTenantResult(
            sourceTenantId: "karlplus", sourceUserId: "gerald-shadow-id", sourceUserName: "xt_meshmakers_gerald");
        var sessionBinding = CrossTenantBinding.ForCrossing("karlplus", "gerald-shadow-id",
            CrossTenantBinding.ForLocalIdentity("meshmakers", "gerald-id"));
        _mappingStore.FindBySourceUserIdsAsync(Arg.Is<IReadOnlyCollection<(string, string)>>(c =>
                HasIdentity(c, "meshmakers", "gerald-id")))
            .Returns([new RtExternalTenantUserMapping { SourceTenantId = "meshmakers", SourceUserId = "gerald-id" }]);

        var result = await _sut.IsExplicitlyProvisionedAsync(parentShadowLogin, sessionBinding);

        result.Should().BeTrue();
    }

    [Fact]
    public async Task IsExplicitlyProvisioned_RenamedShadowSource_DoesNotTakeTheMappingOfTheUserItIsNowNamedAfter()
    {
        var renamedLogin = CreateCrossTenantResult(
            sourceTenantId: "karlplus", sourceUserId: "mallory-shadow-id", sourceUserName: "xt_meshmakers_admin");
        var sessionBinding = CrossTenantBinding.ForCrossing("karlplus", "mallory-shadow-id",
            CrossTenantBinding.ForLocalIdentity("meshmakers", "mallory-id"));
        var adminsMapping = new RtExternalTenantUserMapping
        {
            SourceTenantId = "meshmakers", SourceUserId = "admin-id", SourceUserName = "admin"
        };
        _mappingStore.FindBySourceUserNamesAsync(Arg.Any<IReadOnlyCollection<(string, string)>>())
            .Returns([adminsMapping]);
        _mappingStore.FindBySourceUserIdsAsync(Arg.Is<IReadOnlyCollection<(string, string)>>(c =>
                HasIdentity(c, "meshmakers", "admin-id")))
            .Returns([adminsMapping]);
        _mappingStore.FindBySourceUserIdsAsync(Arg.Is<IReadOnlyCollection<(string, string)>>(c =>
                !HasIdentity(c, "meshmakers", "admin-id")))
            .Returns(Array.Empty<RtExternalTenantUserMapping>());

        var result = await _sut.IsExplicitlyProvisionedAsync(renamedLogin, sessionBinding);

        result.Should().BeFalse("the mapping was made for the admin's id, the login carries Mallory's");
    }

    [Fact]
    public async Task IsExplicitlyProvisioned_NoMappingOnAnyBoundIdentity_IsFalse()
    {
        var parentShadowLogin = CreateCrossTenantResult(
            sourceTenantId: "karlplus", sourceUserId: "gerald-shadow-id", sourceUserName: "xt_meshmakers_gerald");
        var sessionBinding = CrossTenantBinding.ForCrossing("karlplus", "gerald-shadow-id",
            CrossTenantBinding.ForLocalIdentity("meshmakers", "gerald-id"));
        _mappingStore.FindBySourceUserIdsAsync(Arg.Any<IReadOnlyCollection<(string, string)>>())
            .Returns(Array.Empty<RtExternalTenantUserMapping>());

        var result = await _sut.IsExplicitlyProvisionedAsync(parentShadowLogin, sessionBinding);

        result.Should().BeFalse();
    }

    #endregion

    #region FindOrCreateCrossTenantUserAsync - New User

    [Fact]
    public async Task FindOrCreate_WithNoExistingUser_CreatesNewUser()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult(
            firstName: "Gerald",
            lastName: "Lochner",
            email: "admin@test.com");

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);

        SetupTenantRepository();

        // Act
        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        result.Should().NotBeNull();
        result!.UserName.Should().Be("xt_octosystem_admin@test.com");
        result.FirstName.Should().Be("Gerald");
        result.LastName.Should().Be("Lochner");
        result.Email.Should().Be("admin@test.com");
        await _userManager.Received(1).CreateAsync(Arg.Any<RtUser>());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FindOrCreate_NewShadowUser_TakesTheHomeUsersEmailConfirmation(bool homeEmailConfirmed)
    {
        // The shadow user's e-mail counts as confirmed only when the home user's does (it was always true).
        var crossTenantResult = CreateCrossTenantResult(email: "victim@example.com", emailConfirmed: homeEmailConfirmed);
        _userManager.FindByNameAsync("xt_octosystem_admin@test.com").Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id").Returns((RtExternalTenantUserMapping?)null);
        SetupTenantRepository();

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        result!.EmailConfirmed.Should().Be(homeEmailConfirmed);
        await _userManager.Received(1).CreateAsync(Arg.Is<RtUser>(u => u.EmailConfirmed == homeEmailConfirmed));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task FindOrCreate_ExistingShadowUser_SyncsTheEmailConfirmation(bool stored, bool home)
    {
        // Synced on every login like the address - a shadow user created with true by an older version loses it.
        var crossTenantResult = CreateCrossTenantResult(email: "admin@test.com", emailConfirmed: home);
        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "Admin",
            LastName = "User",
            Email = "admin@test.com",
            EmailConfirmed = stored
        };
        _userManager.FindByNameAsync("xt_octosystem_admin@test.com").Returns(existingUser);
        _userManager.UpdateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id").Returns((RtExternalTenantUserMapping?)null);

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        result!.EmailConfirmed.Should().Be(home);
        await _userManager.Received(1).UpdateAsync(existingUser);
    }

    [Fact]
    public async Task FindOrCreate_ExistingShadowUser_UnchangedConfirmation_IsNotWritten()
    {
        var crossTenantResult = CreateCrossTenantResult(email: "admin@test.com", emailConfirmed: true);
        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "Admin",
            LastName = "User",
            Email = "admin@test.com",
            EmailConfirmed = true
        };
        _userManager.FindByNameAsync("xt_octosystem_admin@test.com").Returns(existingUser);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id").Returns((RtExternalTenantUserMapping?)null);

        await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        await _userManager.DidNotReceive().UpdateAsync(Arg.Any<RtUser>());
    }

    [Fact]
    public async Task FindOrCreate_LocalUserWithTheSameEmail_StillGetsItsShadowUser_AndIsNotLinked()
    {
        // AB#8084 pins the existing decision: a cross-tenant shadow user is a dedicated account of the home identity. It is
        // created even when a local user of the tenant has the same e-mail address (refusing it would lock the person out of
        // the child tenant, linking it would hand the local user's roles to the home identity). The duplicate-e-mail rule
        // of the user administration does not apply here; a change needs a product decision.
        var crossTenantResult = CreateCrossTenantResult(email: "admin@test.com");
        var localUser = new RtUser { RtId = OctoObjectId.GenerateNewId(), UserName = "local-admin", Email = "admin@test.com" };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com").Returns((RtUser?)null);
        _userManager.FindByEmailAsync("admin@test.com").Returns(localUser);
        _userManager.CreateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id").Returns((RtExternalTenantUserMapping?)null);
        SetupTenantRepository();

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        result.Should().NotBeNull();
        result!.RtId.Should().NotBe(localUser.RtId);
        result.UserName.Should().Be("xt_octosystem_admin@test.com");
        result.Email.Should().Be("admin@test.com");
        await _userManager.Received(1).CreateAsync(Arg.Is<RtUser>(u => u.UserName == "xt_octosystem_admin@test.com"));
        await _userManager.DidNotReceive().FindByEmailAsync(Arg.Any<string>());
    }

    [Fact]
    public async Task FindOrCreate_ExistingShadowUser_SyncsAnEmailAnotherUserHas()
    {
        // AB#8084 pins the existing decision: the profile sync keeps the shadow user's address equal to the home identity's
        // address on every login, without the duplicate-e-mail rule.
        var crossTenantResult = CreateCrossTenantResult(email: "taken@test.com");
        var existingUser = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = "xt_octosystem_admin@test.com",
            FirstName = "Test",
            LastName = "User",
            Email = "old@test.com"
        };
        var localUser = new RtUser { RtId = OctoObjectId.GenerateNewId(), UserName = "local", Email = "taken@test.com" };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com").Returns(existingUser);
        _userManager.FindByEmailAsync("taken@test.com").Returns(localUser);
        _userManager.UpdateAsync(Arg.Any<RtUser>()).Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id").Returns((RtExternalTenantUserMapping?)null);

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        result!.Email.Should().Be("taken@test.com");
        await _userManager.Received(1).UpdateAsync(existingUser);
    }

    [Fact]
    public async Task FindOrCreate_WithNoExistingUser_CreatesMapping()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult();

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);

        SetupTenantRepository();

        // Act
        await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        await _mappingStore.Received(1).StoreAsync(
            Arg.Is<RtExternalTenantUserMapping>(m =>
                m.SourceTenantId == "octosystem" &&
                m.SourceUserId == "source-user-id" &&
                m.SourceUserName == "admin@test.com"));
    }

    [Fact]
    public async Task FindOrCreate_WithNoExistingUser_AndStoreMappingIfMissingFalse_CreatesUserButNoMapping()
    {
        // AB#7088: the token exchange must not leave a role-less mapping behind for a refused user.
        var crossTenantResult = CreateCrossTenantResult();

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);

        SetupTenantRepository();

        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest", storeMappingIfMissing: false);

        result.Should().NotBeNull();
        await _userManager.Received(1).CreateAsync(Arg.Any<RtUser>());
        await _mappingStore.DidNotReceive().StoreAsync(Arg.Any<RtExternalTenantUserMapping>());
    }

    [Fact]
    public async Task FindOrCreate_WhenCreateFails_ReturnsNull()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult();

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Failed(new IdentityError { Description = "Create failed" }));
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns((RtExternalTenantUserMapping?)null);
        SetupTenantRepository();

        // Act
        var result = await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        result.Should().BeNull();
    }

    [Fact]
    public async Task FindOrCreate_WithExistingMapping_DoesNotCreateNewMapping()
    {
        // Arrange
        var crossTenantResult = CreateCrossTenantResult();
        var existingMapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = "octosystem",
            SourceUserId = "source-user-id",
            SourceUserName = "admin@test.com"
        };

        _userManager.FindByNameAsync("xt_octosystem_admin@test.com")
            .Returns((RtUser?)null);
        _userManager.CreateAsync(Arg.Any<RtUser>())
            .Returns(IdentityResult.Success);
        _mappingStore.FindBySourceUserAsync("octosystem", "source-user-id")
            .Returns(existingMapping);

        SetupTenantRepository();

        // Act
        await _sut.FindOrCreateCrossTenantUserAsync(crossTenantResult, "meshtest");

        // Assert
        await _mappingStore.DidNotReceive().StoreAsync(
            Arg.Is<RtExternalTenantUserMapping>(m => m.RtId != existingMapping.RtId));
    }

    #endregion

    #region Helpers

    private static CrossTenantAuthResult CreateCrossTenantResult(
        string sourceTenantId = "octosystem",
        string sourceUserId = "source-user-id",
        string sourceUserName = "admin@test.com",
        string? firstName = "Admin",
        string? lastName = "User",
        string? email = "admin@test.com",
        bool emailConfirmed = false)
    {
        return new CrossTenantAuthResult
        {
            SourceTenantId = sourceTenantId,
            SourceUserId = sourceUserId,
            SourceUserName = sourceUserName,
            FirstName = firstName,
            LastName = lastName,
            Email = email,
            EmailConfirmed = emailConfirmed
        };
    }

    private static bool HasIdentity(IReadOnlyCollection<(string, string)> identities, string tenant, string user)
        => identities.Contains((tenant, user));

    private static RtUser CreateShadowUser(string userName) => new()
    {
        RtId = OctoObjectId.GenerateNewId(),
        UserName = userName,
        NormalizedUserName = userName.ToUpperInvariant()
    };

    private void SetupTenantRepository(params RtUser[] users)
    {
        var tenantRepository = Substitute.For<ITenantRepository>();
        var session = Substitute.For<IOctoSession>();

        tenantRepository.GetSessionAsync().Returns(session);
        tenantRepository.GetRtEntitiesByTypeAsync<RtUser>(session, Arg.Any<RtEntityQueryOptions>())
            .Returns(Task.FromResult<IResultSet<RtUser>>(new ResultSet<RtUser>(users, users.Length, null, null)));

        _multiTenancyResolver.GetTenantRepository().Returns(tenantRepository);
    }

    #endregion
}
