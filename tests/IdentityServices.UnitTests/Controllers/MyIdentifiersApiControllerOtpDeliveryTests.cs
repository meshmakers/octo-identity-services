using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.SelfService;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.UnitTests.Controllers;

/// <summary>
///     AB#10683 abuse case A6 at the API: <c>phone/start</c> for a tenant without a phone delivery channel answers a
///     clear 503 problem (not an unhandled 500, never "code sent"), and the response carries no code.
/// </summary>
public class MyIdentifiersApiControllerOtpDeliveryTests
{
    private const string TenantId = "acme";
    private const string UserId = "507f1f77bcf86cd799439011";

    [Fact]
    public async Task Phone_start_without_a_delivery_channel_answers_503_without_a_code()
    {
        var selfService = Substitute.For<ISelfServiceIdentifierService>();
        selfService.StartPhoneEnrollmentAsync(TenantId, Arg.Any<RtUser>(), Arg.Any<string>(),
                Arg.Any<CancellationToken>())
            .ThrowsAsync(new OtpDeliveryUnavailableException(TenantId, OtpDeliveryChannelKind.Signal));
        var controller = CreateController(selfService);

        var result = await controller.StartPhoneEnrollment(TenantId,
            new StartPhoneEnrollmentRequestDto { PhoneNumber = "+43 660 0000000" }, CancellationToken.None);

        var problem = result.Result.Should().BeOfType<ObjectResult>().Which;
        problem.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        var details = problem.Value.Should().BeOfType<ProblemDetails>().Which;
        details.Title.Should().Be("Phone verification is not available");
        details.Detail.Should().Contain("no verification code was sent");
    }

    [Fact]
    public async Task Phone_start_other_delivery_failures_still_surface()
    {
        // Only the "no channel configured" case is mapped; a failed bridge call keeps failing loudly.
        var selfService = Substitute.For<ISelfServiceIdentifierService>();
        selfService.StartPhoneEnrollmentAsync(TenantId, Arg.Any<RtUser>(), Arg.Any<string>(),
                Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("bridge failed"));
        var controller = CreateController(selfService);

        var act = () => controller.StartPhoneEnrollment(TenantId,
            new StartPhoneEnrollmentRequestDto { PhoneNumber = "+43 660 0000000" }, CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    private static MyIdentifiersApiController CreateController(ISelfServiceIdentifierService selfService)
    {
        var userManager = Substitute.For<UserManager<RtUser>>(
            Substitute.For<IUserStore<RtUser>>(), null, null, null, null, null, null, null, null);
        userManager.FindByIdAsync(UserId).Returns(new RtUser { UserName = "alice" });
        return new MyIdentifiersApiController(userManager, Substitute.For<ISystemContext>(), selfService,
            Substitute.For<IPreferredChannelService>())
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", UserId)], "test"))
                }
            },
            ProblemDetailsFactory = new PlainProblemDetailsFactory()
        };
    }

    private sealed class PlainProblemDetailsFactory : ProblemDetailsFactory
    {
        public override ProblemDetails CreateProblemDetails(HttpContext httpContext, int? statusCode = null,
            string? title = null, string? type = null, string? detail = null, string? instance = null)
            => new() { Status = statusCode, Title = title, Type = type, Detail = detail, Instance = instance };

        public override ValidationProblemDetails CreateValidationProblemDetails(HttpContext httpContext,
            ModelStateDictionary modelStateDictionary, int? statusCode = null, string? title = null,
            string? type = null, string? detail = null, string? instance = null)
            => new(modelStateDictionary) { Status = statusCode, Title = title, Detail = detail };
    }
}
