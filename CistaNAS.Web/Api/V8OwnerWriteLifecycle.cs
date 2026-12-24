using CistaNAS.Web.Services.V8;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace CistaNAS.Web.Api;

/// <summary>Explicit fixture-only composition of the existing owner mutation
/// routes. Share one drain across all bindings in the isolated host. Does not
/// register routes, stop an external process, cover account/slot/vault/legacy
/// writes, or certify a paired backup.</summary>
internal static class V8OwnerWriteLifecycle
{
    internal static V8SequentialWriterDrain Bind(IEndpointRouteBuilder app, V8SequentialWriterDrain? supplied)
    {
        var drain = supplied ?? new V8SequentialWriterDrain();
        app.ServiceProvider.GetService<IHostApplicationLifetime>()?.ApplicationStopping.Register(drain.StopAccepting);
        return drain;
    }

    internal static void GuardMutations(RouteGroupBuilder routes, V8SequentialWriterDrain drain)
    {
        routes.AddEndpointFilter(async (context, next) =>
        {
            HttpContext http = context.HttpContext;
            if (HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method))
                return await next(context);
            using var lease = drain.TryEnter();
            if (lease is null)
            {
                http.Response.Headers.CacheControl = "no-store";
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
            return await next(context);
        });
    }
}
