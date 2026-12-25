using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class MobileV8EnrollmentPublicCardTests
{
    private const string Account = "synthetic-public-card-account";
    private static readonly Uri Origin = new("https://enrollment.example.test/");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task CopiesExistingPublicCardOnlyOnExplicitActionAndClearsOnLeaving()
    {
        using var app = NewApp();
        Guid deployment = Guid.NewGuid();
        byte[] secret = Encoding.UTF8.GetBytes("generated-fixture-communication-password");
        V8IdentityEnrollment registration;
        try
        {
            registration = V8CommunicationIdentity.CreateEnrollment(secret, V8CommunicationIdentity.CreateSalt(),
                V8CommunicationIdentity.DerivationVersion, deployment, Account);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }

        using var wire = new Wire(deployment, registration);
        using var vm = Open(app, wire);
        vm.OnNavigatedTo();
        await ReadyAsync(vm, () => vm.HasPublicCard);
        Assert.Equal(registration.Card.Fingerprint, vm.Fingerprint);
        Assert.Equal(1, wire.Requests);
        int copies = 0;
        await vm.CopyPublicCardAsync((card, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            AssertCard(registration.Card, card);
            copies++;
            return Task.FromResult(true);
        });
        Assert.Equal(1, copies);
        Assert.Equal(1, wire.Requests);
        Assert.Contains("コピー", vm.Status);

        int exports = 0;
        await vm.ExportPublicCardQrAsync((card, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            AssertCard(registration.Card, card);
            exports++;
            return Task.FromResult(false);
        });
        Assert.Equal(1, exports);
        Assert.Contains("キャンセル", vm.Status);
        await vm.ExportPublicCardQrAsync((card, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            AssertCard(registration.Card, card);
            var pixels = V8ContactQr.Encode(card);
            var decoded = V8ContactQr.Decode(pixels.Pixels, pixels.Width, pixels.Height);
            Assert.Equal(deployment, decoded.DeploymentId);
            Assert.Equal(Account, decoded.AccountId);
            Assert.Equal(64, decoded.Fingerprint.Length);
            Assert.Equal(registration.Card.Fingerprint, decoded.Fingerprint);
            exports++;
            return Task.FromResult(true);
        });
        Assert.Equal(2, exports);
        Assert.Contains("保存しました", vm.Status);
        Assert.Equal(1, wire.Requests);

        vm.OnNavigatedFrom();
        Assert.False(vm.HasPublicCard);
        Assert.Empty(vm.Fingerprint);
        await vm.CopyPublicCardAsync((_, _) => { copies++; return Task.FromResult(true); });
        await vm.ExportPublicCardQrAsync((_, _) => { exports++; return Task.FromResult(true); });
        Assert.Equal(1, copies);
        Assert.Equal(2, exports);
        Assert.Equal(1, wire.Requests);
    }

    [Fact]
    public async Task NewlyRegisteredPublicCardIsCopyableWithoutMoreNetworkRequests()
    {
        using var app = NewApp();
        using var wire = new Wire(Guid.NewGuid(), null);
        using var vm = Open(app, wire);
        vm.OnNavigatedTo();
        await ReadyAsync(vm, () => vm.CanEnroll);
        Assert.False(vm.HasPublicCard);
        int copies = 0;
        await vm.CopyPublicCardAsync((_, _) => { copies++; return Task.FromResult(true); });
        Assert.Equal(0, copies);
        int exports = 0;
        await vm.ExportPublicCardQrAsync((_, _) => { exports++; return Task.FromResult(true); });
        Assert.Equal(0, exports);
        Assert.Equal(1, wire.Requests);
        vm.Passphrase = vm.ConfirmPassphrase = "generated-new-enrollment-password";
        await vm.EnrollCommand.ExecuteAsync(null);
        var registered = Assert.IsType<V8IdentityEnrollment>(wire.Registration);
        Assert.True(vm.HasPublicCard);
        Assert.Equal(registered.Card.Fingerprint, vm.Fingerprint);
        Assert.Empty(vm.Passphrase);
        Assert.Empty(vm.ConfirmPassphrase);

        await vm.CopyPublicCardAsync((card, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            AssertCard(registered.Card, card);
            copies++;
            return Task.FromResult(true);
        });
        Assert.Equal(1, copies);
        await vm.ExportPublicCardQrAsync((card, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            AssertCard(registered.Card, card);
            exports++;
            return Task.FromResult(true);
        });
        Assert.Equal(1, exports);
        Assert.Equal(2, wire.Requests);
        app.ClearSession();
        await ReadyAsync(vm, () => !vm.HasPublicCard);
        Assert.Empty(vm.Fingerprint);
        await vm.ExportPublicCardQrAsync((_, _) => { exports++; return Task.FromResult(true); });
        Assert.Equal(1, exports);
        Assert.Equal(2, wire.Requests);
    }

    private static void AssertCard(V8ContactIdentityCard expected, V8ContactIdentityCard actual)
    {
        Assert.Equal(expected.DeploymentId, actual.DeploymentId);
        Assert.Equal(expected.UserId, actual.UserId);
        Assert.Equal(expected.Fingerprint, actual.Fingerprint);
        Assert.Equal(expected.SigningPublicKey, actual.SigningPublicKey);
        Assert.Equal(JsonSerializer.Serialize(expected, Json), JsonSerializer.Serialize(actual, Json));
    }

    private static async Task ReadyAsync(V8EnrollmentViewModel vm, Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while (vm.IsBusy || !condition())
        {
            Assert.True(string.IsNullOrEmpty(vm.Error), vm.Error);
            await Task.Delay(25, deadline.Token);
        }
    }

    private static AppServices NewApp()
    {
        var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer(Origin.ToString());
        app.Session.SetToken("synthetic-fixture-token");
        return app;
    }

    private static V8EnrollmentViewModel Open(AppServices app, Wire wire)
        => new(app, () => new V8EnrollmentSession(app.Session, Origin, app.Session.AuthenticationVersion,
            new CistaNasV8SigningIdentityClient(Origin, "synthetic-fixture-token", wire)));

    private sealed class Wire(Guid deployment, V8IdentityEnrollment? initial) : HttpMessageHandler
    {
        public V8IdentityEnrollment? Registration { get; private set; } = initial;
        public int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Requests++;
            Assert.Equal(Origin.Host, request.RequestUri!.Host);
            Assert.Equal("/api/v8/signing-identity", request.RequestUri.AbsolutePath);
            if (request.Method == HttpMethod.Get)
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { deploymentId = deployment, userId = Account, enrollment = Registration }) };
            Assert.Equal(HttpMethod.Put, request.Method);
            Assert.Null(Registration);
            Registration = await request.Content!.ReadFromJsonAsync<V8IdentityEnrollment>(Json, ct);
            Assert.NotNull(Registration);
            return new(HttpStatusCode.Created);
        }
    }
}
