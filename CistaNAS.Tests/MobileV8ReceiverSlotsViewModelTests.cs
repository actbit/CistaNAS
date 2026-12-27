using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class MobileV8ReceiverSlotsViewModelTests
{
    [Fact]
    public async Task DisabledSessionNeverOffersOrExecutesReceiverSlotOperations()
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer("http://nas.example.test");
        app.Session.SetToken("synthetic-token");
        var vm = new V8ReceiverSlotsViewModel(app);
        app.Navigation.NavigateToRoot(vm);

        Assert.False(vm.Available);
        Assert.False(vm.IsBound);
        vm.SlotPassphrase = vm.SlotConfirmation = "synthetic slot";
        vm.CommunicationPassphrase = "synthetic communication";
        vm.VaultPassphrase = "synthetic vault";
        await vm.CreateSlotCommand.ExecuteAsync(null);
        await vm.CreateSlotWithVaultCommand.ExecuteAsync(null);
        await vm.RefreshCommand.ExecuteAsync(null);
        await vm.RetryCommand.ExecuteAsync(null);
        Assert.Empty(vm.Slots);
        Assert.False(vm.HasDraft);
        Assert.Null(vm.Error);

        app.Navigation.NavigateToRoot(new ConnectViewModel(app));
        Assert.Empty(vm.SlotPassphrase);
        Assert.Empty(vm.SlotConfirmation);
        Assert.Empty(vm.CommunicationPassphrase);
        Assert.Empty(vm.VaultPassphrase);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AcceptedSetupListIsClearedAndLateRefreshCannotRestoreIt(bool switchEndpoint)
    {
        var deployment = Guid.NewGuid();
        var origin = new Uri("https://mobile-origin.example/");
        const string account = "stable-mobile-user";
        const string token = "synthetic-first-login";
        var enrollment = V8CommunicationIdentity.CreateEnrollment("local-fixture"u8,
            new byte[V8CommunicationIdentity.SaltSize], 1, deployment, account);
        var firstSlot = new V8ReceiverSlotSummary(Guid.NewGuid(), 1, 0);
        var lateSlot = new V8ReceiverSlotSummary(Guid.NewGuid(), 1, 0);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int lists = 0;
        int reads = 0;
        using var handler = new ReceiverSetupWire(async request =>
        {
            Assert.Equal(origin.Host, request.RequestUri!.Host);
            Assert.Equal(token, request.Headers.Authorization?.Parameter);
            Assert.Equal(HttpMethod.Get, request.Method);
            switch (request.RequestUri.AbsolutePath)
            {
                case "/api/v8/signing-identity":
                    Interlocked.Increment(ref reads);
                    return Json(new { deploymentId = deployment, userId = account, enrollment });
                case "/api/v8/receiver-slots":
                    int call = Interlocked.Increment(ref lists);
                    if (call == 1) return Json(new V8ReceiverSlotPage([], null)); // Availability probe only.
                    if (call == 2) return Json(new V8ReceiverSlotPage([firstSlot], null));
                    entered.TrySetResult();
                    await release.Task; // Ignore cancellation to model an old response already in flight.
                    return Json(new V8ReceiverSlotPage([lateSlot], null));
                default:
                    throw new InvalidOperationException("Only receiver setup calls are permitted.");
            }
        });
        var viewer = new RecordingFileViewer();
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), viewer);
        app.Session.ConfigureServer(origin.AbsoluteUri);
        app.Session.SetToken(token);
        using var vm = new V8ReceiverSlotsViewModel(app, () =>
            new V8EnrollmentSession(app.Session, origin, app.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, handler)));
        vm.PropertyChanged += (_, change) =>
        {
            if (change.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy)
                ready.TrySetResult();
        };
        vm.OnNavigatedTo();
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(vm.Available);
        Assert.False(vm.SlotListReady);
        vm.SelfDeployment = deployment.ToString("D");
        vm.SelfAccount = account;
        vm.SelfFingerprint = enrollment.Card.Fingerprint;
        await vm.ConfirmSelfCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound);
        Assert.True(vm.SlotListReady);
        Assert.Equal(firstSlot, Assert.Single(vm.Slots));

        var qrImage = V8ContactQr.Encode(enrollment.Card);
        var qr = V8ContactQr.Decode(qrImage.Pixels, qrImage.Width, qrImage.Height);
        await vm.ImportOwnerQrAsync(_ => Task.FromResult<V8ContactQr.Candidate?>(qr));
        Assert.True(vm.HasOwnerQr);
        Assert.Empty(vm.Owners); // Scanning an otherwise valid owner QR is not approval.
        Assert.Contains(qr.Fingerprint, vm.OwnerQrSummary);

        var cleared = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.Slots.CollectionChanged += (_, _) =>
        {
            if (vm.Slots.Count == 0 && !vm.SlotListReady) cleared.TrySetResult();
        };
        Task refresh = vm.RefreshCommand.ExecuteAsync(null);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (switchEndpoint) app.Session.ConfigureServer("https://new-mobile-origin.example/");
            else app.ClearSession();
        }
        finally { release.TrySetResult(); }
        await refresh.WaitAsync(TimeSpan.FromSeconds(5));
        await cleared.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(vm.Available);
        Assert.False(vm.IsBound);
        Assert.False(vm.SlotListReady);
        Assert.Empty(vm.Slots);
        Assert.Empty(vm.ServerAddress);
        Assert.False(vm.HasOwnerQr);
        Assert.Empty(vm.OwnerQrSummary);
        Assert.Empty(viewer.Launched);
        Assert.Equal(1, reads);
        Assert.Equal(3, lists);
    }

    [Theory]
    [InlineData("verified-normal-writer-v1", true, false)]
    [InlineData("verified-normal-writer-existing-control-v1", false, false)]
    [InlineData("verified-normal-writer-signed-volume-control-v1", false, false)]
    [InlineData("verified-normal-writer-existing-vault-control-v1", false, true)]
    [InlineData("verified-normal-writer-signed-volume-vault-control-v1", false, true)]
    public async Task ExplicitNormalModesGateReceiverSlotMutationWithoutEnablingLegacyControls(string mode, bool readOnly, bool canUseVault)
    {
        var deployment = Guid.NewGuid();
        var origin = new Uri("https://mobile-origin.example/");
        const string account = "stable-mobile-user";
        const string token = "synthetic-mode-login";
        var enrollment = V8CommunicationIdentity.CreateEnrollment("local-mode-fixture"u8,
            new byte[V8CommunicationIdentity.SaltSize], 1, deployment, account);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var handler = new ReceiverSetupWire(request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            var response = request.RequestUri!.AbsolutePath switch
            {
                "/api/v8/signing-identity" => Json(new { deploymentId = deployment, userId = account, enrollment }),
                "/api/v8/receiver-slots" => Json(new V8ReceiverSlotPage([], null)),
                _ => throw new InvalidOperationException("Only receiver discovery is permitted."),
            };
            if (request.RequestUri.AbsolutePath == "/api/v8/signing-identity")
            {
                response.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
                response.Headers.Add("X-CistaNAS-V8-Owner-Mode", mode);
            }
            return Task.FromResult(response);
        });
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer(origin.AbsoluteUri);
        app.Session.SetToken(token);
        using var vm = new V8ReceiverSlotsViewModel(app, () =>
            new V8EnrollmentSession(app.Session, origin, app.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, handler)));
        vm.PropertyChanged += (_, change) =>
        {
            if (change.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy)
                ready.TrySetResult();
        };
        vm.OnNavigatedTo();
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(vm.Available);
        Assert.Equal(readOnly, vm.IsReadOnly);
        Assert.Equal(canUseVault, vm.CanUseVault);
        vm.SelfDeployment = deployment.ToString("D");
        vm.SelfAccount = account;
        vm.SelfFingerprint = enrollment.Card.Fingerprint;
        await vm.ConfirmSelfCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound);
        Assert.Equal(!readOnly, vm.CanCreateSlot);
        vm.OnNavigatedFrom();
        Assert.False(vm.Available);
        Assert.Empty(vm.Slots);
    }

    private static HttpResponseMessage Json<T>(T body) => new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };

    private sealed class ReceiverSetupWire(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request);
    }

    [Fact]
    public void BusyOrNotBoundControlsDoNotChangeOwnerListAndLeavingClearsInput()
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        var vm = new V8ReceiverSlotsViewModel(app)
        {
            OwnerCard = "unverified sample",
            OwnerAccount = "synthetic account",
            OwnerFingerprint = new string('0', 64),
            SelfAccount = "synthetic self",
            SelfDeployment = Guid.NewGuid().ToString(),
            SelfFingerprint = new string('1', 64),
        };
        vm.ConfirmOwnerCommand.Execute(null);
        Assert.Empty(vm.Owners);
        vm.OnNavigatedFrom();
        Assert.Empty(vm.OwnerCard);
        Assert.Empty(vm.OwnerAccount);
        Assert.Empty(vm.OwnerFingerprint);
        Assert.Empty(vm.SelfAccount);
        Assert.Empty(vm.SelfDeployment);
        Assert.Empty(vm.SelfFingerprint);
    }
}
