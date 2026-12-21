using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class MobileV8PasswordVaultViewModelTests
{
    [Fact]
    public async Task VaultSettingsOnlyWritesOnExplicitCommandAndVerifiesNewState()
    {
        using var app = NewApp();
        var deployment = Guid.NewGuid();
        const string account = "verified-mobile-account";
        long revision = 0;
        bool enabled = false;
        using var wire = new ConsentWire(async request =>
        {
            Assert.Equal("vault.example.test", request.RequestUri!.Host);
            Assert.Equal("/api/v8/password-vault/consent", request.RequestUri.AbsolutePath);
            Assert.Equal("fixture-token", request.Headers.Authorization?.Parameter);
            if (request.Method == HttpMethod.Get)
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new { deploymentId = deployment, userId = account, revision, enabled }),
                };
                response.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
                return response;
            }
            Assert.Equal(HttpMethod.Put, request.Method);
            Assert.NotNull(request.Content);
            using var body = JsonDocument.Parse(await request.Content.ReadAsStringAsync());
            Assert.Equal(2, body.RootElement.EnumerateObject().Count());
            Assert.Equal(revision, body.RootElement.GetProperty("expectedRevision").GetInt64());
            enabled = body.RootElement.GetProperty("enabled").GetBoolean();
            revision++;
            return new(HttpStatusCode.NoContent);
        });
        using var vm = Open(app, wire);
        vm.OnNavigatedTo();
        Assert.Equal(0, wire.Count);
        await vm.EnableCommand.ExecuteAsync(null);
        Assert.Equal(0, wire.Count);
        vm.Deployment = deployment.ToString("D");
        vm.Account = account;
        await vm.ReadConsentCommand.ExecuteAsync(null);
        Assert.True(vm.CanEnable);
        Assert.False(enabled);
        Assert.Equal(1, wire.Count);
        await vm.EnableCommand.ExecuteAsync(null);
        Assert.True(enabled);
        Assert.True(vm.CanDisable);
        Assert.False(vm.CanEnable);
        Assert.Equal(3, wire.Count);
        await vm.DisableCommand.ExecuteAsync(null);
        Assert.False(enabled);
        Assert.True(vm.CanEnable);
        Assert.Equal(5, wire.Count);

        vm.Account = "different-account";
        Assert.False(vm.CanEnable);
        await vm.EnableCommand.ExecuteAsync(null);
        Assert.Equal(5, wire.Count);
    }

    [Fact]
    public async Task LateConsentReadCannotEnableControlsAfterEndpointSwitch()
    {
        using var app = NewApp();
        var deployment = Guid.NewGuid();
        const string account = "verified-mobile-account";
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new ConsentWire(async request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            entered.TrySetResult();
            await release.Task;
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new { deploymentId = deployment, userId = account, revision = 1, enabled = true }),
            };
            response.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
            return response;
        });
        using var vm = Open(app, wire);
        vm.OnNavigatedTo();
        vm.Deployment = deployment.ToString("D");
        vm.Account = account;
        var read = vm.ReadConsentCommand.ExecuteAsync(null);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            app.Session.ConfigureServer("https://new.example.test");
        }
        finally { release.TrySetResult(); }
        await read.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(vm.CanDisable);
        Assert.False(vm.CanEnable);
        await vm.DisableCommand.ExecuteAsync(null);
        Assert.Equal(1, wire.Count);
    }

    private static AppServices NewApp()
    {
        var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer("https://vault.example.test");
        app.Session.SetToken("fixture-token");
        return app;
    }

    private static V8PasswordVaultViewModel Open(AppServices app, ConsentWire wire)
    {
        var origin = new Uri("https://vault.example.test/");
        return new(app, () => new V8EnrollmentSession(app.Session, origin, app.Session.AuthenticationVersion,
            new CistaNasV8SigningIdentityClient(origin, "fixture-token", wire)));
    }

    private sealed class ConsentWire(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        public int Count { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Count++;
            return send(request);
        }
    }
}
