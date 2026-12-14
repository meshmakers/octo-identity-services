using FluentAssertions;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Configuration;

public class SignInManagerRegistrationTests
{
    [Fact]
    public void IdentityPersistence_RegistersTheSignInManagerThatKeepsEveryAuthenticationMethod()
    {
        var services = new ServiceCollection();

        services.AddRuntimeEngine()
            .AddOctoIdentityPersistence(_ => new OctoSystemConfiguration(), configureDistributionEventHub: null);

        var effectiveRegistration = services.Last(descriptor => descriptor.ServiceType == typeof(SignInManager<RtUser>));
        effectiveRegistration.ImplementationType.Should().Be(typeof(OctoSignInManager));
    }
}
