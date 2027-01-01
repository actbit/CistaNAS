using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class DesktopV8ReceiverSessionTests
{
    private static readonly Guid Deployment = Guid.Parse("676d3199-49ab-4a13-bc93-2e081c4070b1");
    private static readonly Uri Original = new("https://desktop-origin.example/");
    private const string Bearer = "test-only-login-token";

    [Fact]
    public async Task ReceiverControlRequiresBothRoutesAndOldSessionEndsOnEndpointChange()
    {
        var enrollment = MakeEnrollment();
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        using var wire = new Wire((request, _) =>
        {
            Assert.Equal(Original.Host, request.RequestUri!.Host);
            Assert.Equal(Bearer, request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Null(request.Content);
            Interlocked.Increment(ref calls);
            return Task.FromResult(request.RequestUri.AbsolutePath switch
            {
                "/api/v8/signing-identity" => Json(new { deploymentId = Deployment, userId = "stable-user", enrollment }),
                "/api/v8/receiver-slots" => Json(new V8ReceiverSlotPage([], null)),
                _ => throw new InvalidOperationException(),
            });
        });

        var model = MakeModel((uri, token) =>
        {
            Assert.Equal(Original, uri);
            Assert.Equal(Bearer, token);
            return new(uri, token, wire);
        });
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.CanManageV8ReceiverSlots) && model.CanManageV8ReceiverSlots)
                opened.TrySetResult();
        };

        Assert.False(model.CanManageV8ReceiverSlots);
        await model.LoginCommand.ExecuteAsync(null);
        await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, calls);
        var session = model.CurrentV8ReceiverSession!;
        Assert.Equal("stable-user", session.State.UserId);
        model.ServerUrl = "https://different-endpoint.example";
        Assert.True(session.Lifetime.IsCancellationRequested);
        Assert.False(model.CanManageV8ReceiverSlots);
        Assert.Null(model.CurrentV8ReceiverSession);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.Client.GetOwnAsync());
        await model.LogoutCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task ReceiverSetupAvailabilityAndSessionEndImmediatelyOnLogout()
    {
        var enrollment = MakeEnrollment();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new Wire((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/v8/signing-identity" => Json(new { deploymentId = Deployment, userId = "stable-user", enrollment }),
            "/api/v8/receiver-slots" => Json(new V8ReceiverSlotPage([], null)),
            _ => throw new InvalidOperationException("Only receiver setup calls are permitted."),
        }));
        var model = MakeModel((origin, bearer) => new(origin, bearer, wire));
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.CanManageV8ReceiverSlots) && model.CanManageV8ReceiverSlots)
                ready.TrySetResult();
        };

        await model.LoginCommand.ExecuteAsync(null);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var session = Assert.IsType<DesktopV8ReceiverSession>(model.CurrentV8ReceiverSession);

        await model.LogoutCommand.ExecuteAsync(null);

        Assert.False(model.CanManageV8ReceiverSlots);
        Assert.Null(model.CurrentV8ReceiverSession);
        Assert.True(session.Lifetime.IsCancellationRequested);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.Client.GetOwnAsync());
    }

    [Fact]
    public async Task CleartextLoginNeverConstructsV8Transport()
    {
        int opened = 0;
        var model = MakeModel((_, _) =>
        {
            Interlocked.Increment(ref opened);
            throw new InvalidOperationException();
        });
        model.ServerUrl = "http://desktop-origin.example";
        await model.LoginCommand.ExecuteAsync(null);
        Assert.True(model.IsLoggedIn);
        Assert.False(model.CanManageV8ReceiverSlots);
        Assert.Equal(0, opened);
        await model.LogoutCommand.ExecuteAsync(null);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FirstEnrollmentUsesPublicProofAndOnlyDisplaysMatchingReadback(bool otherAlreadyEnrolled)
    {
        const string passphrase = "fixture-local-only-passphrase-not-on-wire";
        V8IdentityEnrollment? stored = null;
        int firstWrites = 0;
        var enrolledSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var receiptReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new Wire(async (request, ct) =>
        {
            Assert.Equal(Original.Host, request.RequestUri!.Host);
            Assert.Equal(Bearer, request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            if (request.RequestUri.AbsolutePath == "/api/v8/receiver-slots")
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                receiptReady.TrySetResult();
                return Json(new V8ReceiverSlotPage([], null));
            }
            Assert.Equal("/api/v8/signing-identity", request.RequestUri.AbsolutePath);
            if (request.Method == HttpMethod.Get)
                return Json(new { deploymentId = Deployment, userId = "stable-user", enrollment = stored });
            Assert.Equal(HttpMethod.Put, request.Method);
            Interlocked.Increment(ref firstWrites);
            var json = await request.Content!.ReadAsStringAsync(ct);
            Assert.DoesNotContain(passphrase, json);
            using var doc = JsonDocument.Parse(json);
            Assert.Equal(new[] { "card", "derivationVersion", "salt", "signature" },
                doc.RootElement.EnumerateObject().Select(p => p.Name));
            stored = otherAlreadyEnrolled ? MakeEnrollment()
                : doc.RootElement.Deserialize<V8IdentityEnrollment>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
            Assert.NotNull(stored);
            return new(otherAlreadyEnrolled ? HttpStatusCode.Conflict : HttpStatusCode.Created);
        });
        var model = MakeModel((uri, token) => new(uri, token, wire));
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.CanEnrollV8Signer) && model.CanEnrollV8Signer)
                enrolledSignal.TrySetResult();
        };
        Assert.False(model.CanEnrollV8Signer);
        await model.LoginCommand.ExecuteAsync(null);
        await enrolledSignal.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, firstWrites);
        Assert.False(model.CanManageV8ReceiverSlots);
        var session = model.CurrentV8EnrollmentSession!;
        var attempt = Prepare(session, passphrase);
        var shown = await model.RegisterV8SignerAsync(session, attempt, CancellationToken.None);
        await receiptReady.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, firstWrites);
        Assert.False(model.CanEnrollV8Signer);
        Assert.Null(model.CurrentV8EnrollmentSession);
        if (otherAlreadyEnrolled)
            Assert.Null(shown);
        else
        {
            Assert.NotNull(shown);
            Assert.Equal("stable-user", shown.UserId);
            Assert.Equal(Deployment, shown.DeploymentId);
            Assert.Equal(64, shown.Fingerprint.Length);
            Assert.Equal(attempt.Card.Fingerprint, shown.Fingerprint);
            Assert.Equal(attempt.Card.SigningPublicKey, shown.SigningPublicKey);
        }
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            model.RegisterV8SignerAsync(session, attempt, CancellationToken.None));
        Assert.Equal(1, firstWrites);
        await model.LogoutCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task LateEnrollmentFromChangedEndpointCannotPublishOrReadBack()
    {
        var putEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var putRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var available = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reads = 0;
        using var wire = new Wire(async (request, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                Interlocked.Increment(ref reads);
                return Json(new { deploymentId = Deployment, userId = "stable-user", enrollment = (object?)null });
            }
            putEntered.TrySetResult();
            await putRelease.Task; // Simulate a server that committed before seeing the cancellation.
            return new(HttpStatusCode.Created);
        });
        var model = MakeModel((uri, token) => new(uri, token, wire));
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.CanEnrollV8Signer) && model.CanEnrollV8Signer)
                available.TrySetResult();
        };
        await model.LoginCommand.ExecuteAsync(null);
        await available.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var session = model.CurrentV8EnrollmentSession!;
        var draft = Prepare(session, "fixture-slow-enrollment");
        Task<V8ContactIdentityCard?> registration = model.RegisterV8SignerAsync(session, draft, CancellationToken.None);
        try
        {
            await putEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            model.ServerUrl = "https://different-endpoint.example";
        }
        finally { putRelease.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await registration);
        Assert.True(session.Lifetime.IsCancellationRequested);
        Assert.False(model.CanEnrollV8Signer);
        Assert.False(model.CanManageV8ReceiverSlots);
        Assert.Equal(1, reads);
        await model.LogoutCommand.ExecuteAsync(null);
    }

    private static V8IdentityEnrollment Prepare(DesktopV8ReceiverSession session, string phrase)
    {
        var bytes = Encoding.UTF8.GetBytes(phrase);
        try { return session.Client.PrepareEnrollment(session.State, bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    [Fact]
    public async Task VaultSettingsUsesCurrentHttpsLoginEvenWithoutSlotEnrollment()
    {
        int vaultReads = 0;
        using var wire = new Wire((request, _) =>
        {
            Assert.Equal(Original.Host, request.RequestUri!.Host);
            Assert.Equal(HttpMethod.Get, request.Method);
            if (request.RequestUri.AbsolutePath == "/api/v8/signing-identity")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            Assert.Equal("/api/v8/password-vault/consent", request.RequestUri.AbsolutePath);
            vaultReads++;
            var result = Json(new { deploymentId = Deployment, userId = "stable-user", revision = 0, enabled = false });
            result.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
            return Task.FromResult(result);
        });
        var model = MakeModel((origin, bearer) => new(origin, bearer, wire));
        await model.LoginCommand.ExecuteAsync(null);
        var session = Assert.IsType<DesktopV8VaultSession>(model.CurrentV8VaultSession);
        Assert.False(model.CanManageV8ReceiverSlots);
        Assert.Equal(0, vaultReads);
        var consent = Assert.IsType<V8VaultConsentSnapshot>(
            await session.Client.GetVaultConsentAsync(Deployment, "stable-user", session.Lifetime));
        Assert.False(consent.Enabled);
        Assert.Equal(1, vaultReads);

        model.ServerUrl = "https://different-endpoint.example";
        Assert.False(model.CanOpenV8PasswordVault);
        Assert.Null(model.CurrentV8VaultSession);
        Assert.True(session.Lifetime.IsCancellationRequested);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.Client.GetVaultConsentAsync(Deployment, "stable-user"));
        await model.LogoutCommand.ExecuteAsync(null);
    }

    [Theory]
    [InlineData("verified-normal-writer-v1", false, false, false)]
    [InlineData("verified-normal-writer-existing-control-v1", true, false, false)]
    [InlineData("verified-normal-writer-signed-volume-control-v1", true, true, false)]
    [InlineData("verified-normal-writer-existing-vault-control-v1", true, false, true)]
    [InlineData("verified-normal-writer-signed-volume-vault-control-v1", true, true, true)]
    [InlineData("verified-normal-writer-mixed-strict-signed-volume-control-v1", true, true, false)]
    [InlineData("verified-normal-writer-mixed-strict-signed-volume-vault-control-v1", true, true, true)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-v1", false, true, false)]
    [InlineData("verified-normal-writer-mixed-standard-existing-control-v1", true, false, false)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-control-v1", true, true, false)]
    [InlineData("verified-normal-writer-mixed-standard-existing-vault-control-v1", true, false, true)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-vault-control-v1", true, true, true)]
    public async Task ExplicitNormalModesSeparateExistingControlsSignedCreationAndLegacyVault(string mode, bool canWrite, bool canCreateSigned, bool canUseVault)
    {
        var enrollment = MakeEnrollment();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new Wire((request, _) =>
        {
            Assert.True(request.Method == HttpMethod.Get || request.Method == HttpMethod.Head);
            var response = request.RequestUri!.AbsolutePath switch
            {
                "/api/v8/signing-identity" => Json(new { deploymentId = Deployment, userId = "stable-user", enrollment }),
                "/api/v8/receiver-slots" => Json(new V8ReceiverSlotPage([], null)),
                "/api/v8/owner/volumes/capability" => new HttpResponseMessage(HttpStatusCode.NotFound),
                _ => throw new InvalidOperationException("Only V8 discovery is permitted."),
            };
            if (request.RequestUri.AbsolutePath == "/api/v8/signing-identity")
            {
                response.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
                response.Headers.Add("X-CistaNAS-V8-Owner-Mode", mode);
            }
            return Task.FromResult(response);
        });
        var model = MakeModel((origin, bearer) => new(origin, bearer, wire), legacyVolume: true);
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.CanManageV8ReceiverSlots) && model.CanManageV8ReceiverSlots)
                ready.TrySetResult();
        };
        await model.LoginCommand.ExecuteAsync(null);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
        bool mixed = mode.Contains("-mixed-", StringComparison.Ordinal);
        Assert.Equal(!mixed, model.IsV8LimitedControlPlane);
        Assert.Equal(mixed, model.IsV8DefaultCreation);
        if (mixed) Assert.Equal("legacy-v7", Assert.Single(model.Volumes).Name);
        else Assert.Empty(model.Volumes);
        Assert.False(model.LegacyCreationVisible);
        if (mixed)
        {
            model.ShowLegacyCreation = true;
            Assert.True(model.LegacyCreationVisible);
            model.ShowLegacyCreation = false;
        }
        Assert.Equal(canWrite, model.CanWriteV8ExistingControls);
        Assert.Equal(canUseVault, model.CanOpenV8PasswordVault);
        Assert.False(model.IsAdmin);
        Assert.False(model.CanEnrollV8Signer);
        var session = Assert.IsType<DesktopV8ReceiverSession>(model.CurrentV8ReceiverSession);
        Assert.Equal(canCreateSigned, session.Client.CanCreateSignedOwnerVolume);
        Assert.Equal(canUseVault, session.Client.CanUsePasswordVault);
        await model.LogoutCommand.ExecuteAsync(null);
        Assert.False(model.CanWriteV8ExistingControls);
        Assert.False(model.IsV8DefaultCreation);
        Assert.False(model.ShowLegacyCreation);
        Assert.Null(model.CurrentV8ReceiverSession);
    }

    [Fact]
    public async Task AmbiguousDiscoveryBlocksLegacyCreationUntilAnExplicitLegacyProbe()
    {
        int count = 0;
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var model = MakeModel((origin, bearer) => new(origin, bearer, new Wire((request, _) =>
        {
            Assert.Equal("/api/v8/signing-identity", request.RequestUri!.AbsolutePath);
            if (Interlocked.Increment(ref count) == 1)
            {
                observed.TrySetResult();
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        })), legacyVolume: true);
        await model.LoginCommand.ExecuteAsync(null);
        await observed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(model.V8CreationProfileResolved);
        Assert.False(model.LegacyCreationVisible);
        Assert.Single(model.Volumes, v => v.Name == "legacy-v7");
        await model.RetryV8CreationProfileCommand.ExecuteAsync(null);
        Assert.True(model.V8CreationProfileResolved);
        Assert.True(model.V8CreationUnavailable);
        Assert.False(model.LegacyCreationVisible);
        model.ShowLegacyCreation = true;
        Assert.True(model.LegacyCreationVisible);
        await model.LogoutCommand.ExecuteAsync(null);
        Assert.False(model.ShowLegacyCreation);
        Assert.False(model.V8CreationProfileResolved);
    }

    private static MainViewModel MakeModel(Func<Uri, string, CistaNasV8SigningIdentityClient> createV8, bool legacyVolume = false) =>
        new(uri => new HttpClient(new Wire((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/v1/auth/login" => Json(new { accessToken = Bearer }),
            "/api/v1/volumes" => legacyVolume ? Json(new[] { new { name = "legacy-v7", encryptionMode = "group-e2ee-v7", encrypted = true, ownerUser = "stable-user", isHome = false, authorizedUsers = Array.Empty<string>(), authorizedGroups = Array.Empty<string>() } }) : Json(Array.Empty<object>()),
            _ => new(HttpStatusCode.NotFound),
        }))) { BaseAddress = uri }, () => Task.CompletedTask, connectV8: createV8)
        { ServerUrl = Original.AbsoluteUri, Username = "old-login-name", Password = "fixture-login" };

    private static V8IdentityEnrollment MakeEnrollment()
    {
        var bytes = Encoding.UTF8.GetBytes("fixture-local-communication-passphrase");
        try { return V8CommunicationIdentity.CreateEnrollment(bytes, new byte[V8CommunicationIdentity.SaltSize], 1, Deployment, "stable-user"); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static HttpResponseMessage Json<T>(T body) => new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
    private sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }
}
