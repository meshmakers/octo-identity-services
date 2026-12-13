using System.Runtime.CompilerServices;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>AB#10863 TEMPORARY spike instrumentation - lane only, never merged.</summary>
internal static class Ab10863TimingInit
{
#pragma warning disable CA2255
    [ModuleInitializer]
    internal static void Init()
#pragma warning restore CA2255
    {
        IdentityServerPersistence.Ab10863Timing.ContextProvider = static () =>
        {
            var ctx = TestContext.Current;
            return (ctx.TestClass?.TestClassName, ctx.Test?.TestDisplayName, ctx.PipelineStage.ToString());
        };
        IdentityServerPersistence.Ab10863Timing.Record("process.start", 0);
    }
}
