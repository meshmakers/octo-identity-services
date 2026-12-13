using System.Diagnostics;
using System.Reflection;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#10863 TEMPORARY spike instrumentation - lane only, never merged. Times the tenant lifecycle calls
///     (Create*/Drop*/Delete* ...Tenant...Async) of the system context and records them as sysctx.&lt;Method&gt;.
/// </summary>
public class Ab10863SystemContextProxy : DispatchProxy
{
    private ISystemContext _inner = null!;

    public static ISystemContext Wrap(ISystemContext inner)
    {
        var proxy = Create<ISystemContext, Ab10863SystemContextProxy>();
        ((Ab10863SystemContextProxy)(object)proxy)._inner = inner;
        return proxy;
    }

    public static void Decorate(IServiceCollection services)
    {
        var descriptor = services.LastOrDefault(d => d.ServiceType == typeof(ISystemContext) && !d.IsKeyedService);
        if (descriptor?.ImplementationType == null)
        {
            return;
        }

        var implementationType = descriptor.ImplementationType;
        services.Remove(descriptor);
        services.Add(new ServiceDescriptor(typeof(ISystemContext),
            sp => Wrap((ISystemContext)ActivatorUtilities.CreateInstance(sp, implementationType)),
            descriptor.Lifetime));
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var name = targetMethod!.Name;
        var timed = name.Contains("Tenant") &&
                    (name.StartsWith("Create") || name.StartsWith("Drop") || name.StartsWith("Delete"));
        if (!timed)
        {
            return Rethrow(() => targetMethod.Invoke(_inner, args));
        }

        var sw = Stopwatch.StartNew();
        var result = Rethrow(() => targetMethod.Invoke(_inner, args));
        if (result is Task task)
        {
            task.ContinueWith(_ => IdentityServerPersistence.Ab10863Timing.Record("sysctx." + name,
                sw.Elapsed.TotalMilliseconds), TaskContinuationOptions.ExecuteSynchronously);
        }
        else
        {
            IdentityServerPersistence.Ab10863Timing.Record("sysctx." + name, sw.Elapsed.TotalMilliseconds);
        }

        return result;
    }

    private static object? Rethrow(Func<object?> call)
    {
        try
        {
            return call();
        }
        catch (TargetInvocationException ex) when (ex.InnerException != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }
}
