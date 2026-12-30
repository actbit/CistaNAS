using CistaNAS.Web.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace CistaNAS.Tests;

public sealed class V8VerifiedServingEndpointRegistrationTests
{
    [Fact]
    public async Task UnadmittedRuntimeCannotRegisterAnyVerifiedServingEndpoint()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        await using var app = builder.Build();
        IEndpointRouteBuilder routes = app;
        Assert.Empty(routes.DataSources);
        Assert.Throws<InvalidOperationException>(() => app.MapVerifiedV8Serving(null, null));
        Assert.Empty(routes.DataSources);
    }
}
