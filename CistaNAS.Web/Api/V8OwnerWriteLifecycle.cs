using CistaNAS.Web.Services.V8;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace CistaNAS.Web.Api;

/// <summary>Shared in-process drain for explicitly mapped V8 mutation routes.
/// Does not register new routes, stop an external process, cover legacy or
/// non-route writes, or certify a paired backup.</summary>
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
