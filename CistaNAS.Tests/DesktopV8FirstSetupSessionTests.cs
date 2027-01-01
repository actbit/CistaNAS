using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class DesktopV8FirstSetupSessionTests
{
    private static readonly Uri Origin = new("https://127.0.0.1:41231/");
    private static readonly Guid Deployment = Guid.Parse("676d3199-49ab-4a13-bc93-2e081c4070b1");
    private const string Owner = "stable-owner";
    private const string Username = "setup-admin";
    private const string Mode = "verified-standard-local-first-setup-v1";

    [Fact]
    public async Task NewSetupHasDedicatedEntryAndReauthenticatesSameOriginWithoutPersistingCredentials()
    {
        var signInReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? setupBody = null;
        int initialLogins = 0, renewedLogins = 0, clientConnections = 0, firstPuts = 0, firstGets = 0;
        byte[]? persistedPublic = null;
        var signing = "synthetic communication phrase"u8.ToArray();
        var volumePass = "synthetic volume passphrase"u8.ToArray();
        var vm = new MainViewModel(uri => new HttpClient(new Wire(async (request, ct) =>
        {
            Assert.Equal(Origin, new Uri(request.RequestUri!.GetLeftPart(UriPartial.Authority)));
            if (request.RequestUri.AbsolutePath == "/api/v1/auth/login")
            {
                initialLogins++;
                return Json(new { accessToken = "initial-token" });
            }
            if (request.RequestUri.AbsolutePath == "/api/v1/volumes") return Json(Array.Empty<object>());
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        })) { BaseAddress = uri }, unmountAll: () => Task.CompletedTask,
            connectV8: (uri, bearer) =>
            {
                Assert.Equal(Origin, uri);
                int connection = ++clientConnections;
                return new CistaNasV8SigningIdentityClient(uri, bearer, new Wire(async (request, ct) =>
                {
                    Assert.Equal(Origin, new Uri(request.RequestUri!.GetLeftPart(UriPartial.Authority)));
                    Assert.Equal(connection == 1 ? "initial-token" : "renewed-token", request.Headers.Authorization?.Parameter);
                    string path = request.RequestUri.AbsolutePath;
                    if (path == "/api/v8/signing-identity")
                    {
                        Assert.Equal(HttpMethod.Get, request.Method);
                        return ModeResponse(Json(new { deploymentId = Deployment, userId = Owner, enrollment = (object?)null }));
                    }
                    if (path.EndsWith("/first-signed-creation", StringComparison.Ordinal))
                    {
                        Assert.Equal(2, connection);
                        if (request.Method == HttpMethod.Put)
                        {
                            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
                            Assert.DoesNotContain(Encoding.UTF8.GetString(signing), Encoding.UTF8.GetString(bytes));
                            Assert.DoesNotContain(Encoding.UTF8.GetString(volumePass), Encoding.UTF8.GetString(bytes));
                            if (persistedPublic is null) persistedPublic = bytes;
                            else Assert.Equal(persistedPublic, bytes);
                            firstPuts++;
                            var reply = new HttpResponseMessage(firstPuts == 1 ? HttpStatusCode.Created : HttpStatusCode.NoContent);
                            if (firstPuts == 1) reply.Headers.Location = new Uri(path, UriKind.Relative);
                            return reply;
                        }
                        Assert.Equal(HttpMethod.Get, request.Method);
                        firstGets++;
                        return ModeResponse(new HttpResponseMessage(HttpStatusCode.OK)
                        { Content = new ByteArrayContent(persistedPublic!) { Headers = { ContentType = new("application/json") } } });
                    }
                    throw new InvalidOperationException("Unexpected setup route.");
                }));
            },
            connectV8SetupLogin: uri => new HttpClient(new Wire(async (request, ct) =>
            {
                Assert.Equal(Origin, uri);
                Assert.Equal("/api/v1/auth/login", request.RequestUri!.AbsolutePath);
                Assert.Null(request.Headers.Authorization);
                setupBody = await request.Content!.ReadAsStringAsync(ct);
                renewedLogins++;
                return Json(new { accessToken = "renewed-token" });
            })) { BaseAddress = uri })
        { ServerUrl = Origin.AbsoluteUri, Username = Username, Password = "initial-login-fixture" };
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.CanStartV8FirstSetup) && vm.CanStartV8FirstSetup)
                signInReady.TrySetResult();
        };
        try
        {
            await vm.LoginCommand.ExecuteAsync(null);
            await signInReady.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(vm.IsV8FirstSetup);
            Assert.True(vm.IsV8LimitedControlPlane);
            Assert.False(vm.IsV8ExistingVolumeHome);
            Assert.False(vm.LegacyCreationVisible);
            Assert.False(vm.CanEnrollV8Signer);
            Assert.False(vm.CanManageV8ReceiverSlots);
            Assert.False(vm.CanManageV8OwnerVolumes);
            Assert.False(vm.CanOpenV8PasswordVault);
            Assert.Empty(vm.Password);
            Assert.Equal(1, initialLogins);
            Assert.Equal(0, renewedLogins);
            var old = Assert.IsType<DesktopV8ReceiverSession>(vm.CurrentV8FirstSetupSession);
            var publicDraft = old.Client.PrepareStandardFirstSetupEnrollment(old.State, signing);
            Assert.Equal(0, firstPuts);
            using var newLogin = await vm.ReauthenticateV8FirstSetupAsync(old, Username, "fresh-login-fixture", default);
            Assert.Equal(1, renewedLogins);
            Assert.DoesNotContain("initial-login-fixture", setupBody!);
            Assert.Contains("fresh-login-fixture", setupBody!);
            Assert.Throws<InvalidDataException>(() => newLogin.Client.PrepareStandardFirstSetupVolume(newLogin.State,
                Deployment, new(Owner, new string('A', 64)), publicDraft, Guid.NewGuid(), volumePass, signing));
            Guid id = Guid.NewGuid();
            var prepared = newLogin.Client.PrepareStandardFirstSetupVolume(newLogin.State, Deployment,
                new(Owner, publicDraft.Card.Fingerprint), publicDraft, id, volumePass, signing);
            Assert.Equal(V8OwnerVolumeCreation.Created, await newLogin.Client.CreateStandardFirstSetupVolumeAsync(prepared));
            Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await newLogin.Client.CreateStandardFirstSetupVolumeAsync(prepared));
            Assert.Equal(2, firstPuts); Assert.Equal(2, firstGets);
            vm.ServerUrl = "https://127.0.0.1:41232";
            Assert.False(vm.CanStartV8FirstSetup);
            Assert.False(vm.IsV8FirstSetup);
            Assert.True(old.Lifetime.IsCancellationRequested);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => newLogin.Client.GetOwnAsync());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vm.ReauthenticateV8FirstSetupAsync(old, Username, "no-send", default));
            Assert.Equal(1, renewedLogins);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(signing);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(volumePass);
            await vm.LogoutCommand.ExecuteAsync(null);
        }
    }

    [Fact]
    public async Task InitialAccountSetupUsesOneCredentialSnapshotAndClearsInputsBeforeAwait()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        const string original = "synthetic-initial-credential";
        int loginCount = 0;
        var vm = new MainViewModel(uri => new HttpClient(new Wire(async (request, ct) =>
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/api/v1/auth/setup":
                    using (var json = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(ct)))
                    {
                        Assert.Equal(Username, json.RootElement.GetProperty("username").GetString());
                        Assert.Equal(original, json.RootElement.GetProperty("password").GetString());
                    }
                    entered.TrySetResult();
                    await release.Task.WaitAsync(ct);
                    return Json(new { });
                case "/api/v1/auth/login":
                    using (var json = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(ct)))
                    {
                        Assert.Equal(Username, json.RootElement.GetProperty("username").GetString());
                        Assert.Equal(original, json.RootElement.GetProperty("password").GetString());
                    }
                    loginCount++;
                    return Json(new { accessToken = "synthetic-setup-token" });
                case "/api/v1/volumes": return Json(Array.Empty<object>());
                default: return new(HttpStatusCode.NotFound);
            }
        })) { BaseAddress = uri }, unmountAll: () => Task.CompletedTask)
        { ServerUrl = Origin.AbsoluteUri, SetupUsername = Username, SetupPassword = original, SetupConfirmPassword = original };
        try
        {
            var task = vm.SetupCommand.ExecuteAsync(null);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal("", vm.SetupPassword); Assert.Equal("", vm.SetupConfirmPassword);
            // Even if a stale editable form changes during account creation,
            // the automatically authenticated account uses the original input.
            vm.SetupUsername = "different-account";
            vm.SetupPassword = vm.SetupConfirmPassword = "different-credential";
            release.TrySetResult();
            await task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(vm.IsLoggedIn); Assert.Equal(Username, vm.Username);
            Assert.Equal("", vm.SetupPassword); Assert.Equal("", vm.SetupConfirmPassword);
            Assert.Equal(1, loginCount);
        }
        finally { release.TrySetResult(); await vm.LogoutCommand.ExecuteAsync(null); }
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
    private static HttpResponseMessage ModeResponse(HttpResponseMessage reply)
    {
        reply.Headers.CacheControl = new() { NoStore = true };
        reply.Headers.TryAddWithoutValidation("X-CistaNAS-V8-Owner-Mode", Mode);
        return reply;
    }
    private sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => send(request, cancellationToken);
    }
}
