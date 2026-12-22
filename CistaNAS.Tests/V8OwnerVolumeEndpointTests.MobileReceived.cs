using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
    private static async Task VerifyMobileReceivedSlotAsync(Uri origin, string token, Guid deployment,
        V8SlotSignerPin recipient, V8SlotSignerPin owner, V8ContactIdentityCard ownerCard,
        Guid slotId, Guid volumeId, Guid expectedFileId, Guid anotherFileId, Func<HttpMessageHandler> transport)
    {
        using var heldEnvelope = new HoldMobileReceivedEnvelope(transport());
        using var observed = new ObserveV8DiscoveryFixtureRequests(heldEnvelope);
        using var mobile = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        mobile.Session.ConfigureServer(origin.AbsoluteUri);
        mobile.Session.SetToken(token);
        using var vm = new V8ReceiverSlotsViewModel(mobile, () =>
            new V8EnrollmentSession(mobile.Session, origin, mobile.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, observed)));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult();
        };
        mobile.Navigation.NavigateToRoot(vm);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(vm.Available, vm.Error);
        vm.SelfDeployment = deployment.ToString("D");
        vm.SelfAccount = recipient.UserId;
        vm.SelfFingerprint = recipient.Fingerprint;
        await vm.ConfirmSelfCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound, vm.Error);
        var slot = Assert.Single(vm.Slots, x => x.SlotId == slotId);

        await vm.ShowReceivedVolumesCommand.ExecuteAsync(slot);
        var hint = Assert.Single(vm.ReceivedVolumes);
        Assert.Equal((volumeId, owner.UserId, 1), (hint.VolumeId, hint.OwnerId, hint.KeyEpoch));
        Assert.Equal(0, observed.EnvelopeRequests);
        Assert.Empty(vm.CertifiedReceivedVolume);
        await vm.RefreshReceivedFilesCommand.ExecuteAsync(null);
        Assert.Empty(vm.ReceivedFiles);
        Assert.Equal(0, observed.EnvelopeRequests);

        vm.SelectedReceivedVolume = hint;
        Assert.True(vm.HasSelectedReceivedVolume);
        vm.ReceivedOwnerAccount = owner.UserId;
        vm.ReceivedOwnerCard = JsonSerializer.Serialize(ownerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        vm.ReceivedOwnerFingerprint = new string('F', 64);
        await vm.CertifyReceivedVolumeCommand.ExecuteAsync(null);
        Assert.Empty(vm.CertifiedReceivedVolume);
        Assert.Equal(0, observed.EnvelopeRequests);

        vm.ReceivedOwnerFingerprint = owner.Fingerprint;
        string validOwnerCard = vm.ReceivedOwnerCard;
        vm.ReceivedOwnerCard = validOwnerCard.Insert(1, $"\"userId\":{JsonSerializer.Serialize(owner.UserId)},");
        await vm.CertifyReceivedVolumeCommand.ExecuteAsync(null);
        Assert.Empty(vm.CertifiedReceivedVolume);
        Assert.Equal(0, observed.EnvelopeRequests);
        vm.ReceivedOwnerCard = validOwnerCard;
        await vm.CertifyReceivedVolumeCommand.ExecuteAsync(null);
        Assert.Contains(volumeId.ToString("D"), vm.CertifiedReceivedVolume);
        Assert.Contains("未解錠", vm.CertifiedReceivedVolume);
        Assert.Equal(1, observed.EnvelopeRequests);
        Assert.True(vm.HasCertifiedSelection);
        await vm.RefreshReceivedFilesCommand.ExecuteAsync(null);
        Assert.Equal(2, vm.ReceivedFiles.Count);
        Assert.Contains(new V8ReceivedFileCandidateRow(expectedFileId, 1), vm.ReceivedFiles);
        Assert.Contains(new V8ReceivedFileCandidateRow(anotherFileId, 1), vm.ReceivedFiles);
        Assert.Contains("未照合", vm.ReceivedFileStatus);
        Assert.Equal(2, observed.EnvelopeRequests);
        heldEnvelope.HoldNext = true;
        var stale = vm.CertifyReceivedVolumeCommand.ExecuteAsync(null);
        try
        {
            await heldEnvelope.Entered.Task.WaitAsync(TimeSpan.FromSeconds(15));
            vm.SelectedReceivedVolume = null;
            vm.SelectedReceivedVolume = hint;
            vm.ReceivedOwnerAccount = "";
        }
        finally { heldEnvelope.Release.TrySetResult(); }
        await stale;
        Assert.Equal(3, observed.EnvelopeRequests);
        Assert.Empty(vm.CertifiedReceivedVolume);
        Assert.Empty(vm.ReceivedFiles);
        Assert.False(vm.HasCertifiedSelection);

        observed.HoldNextPage = true;
        var late = vm.ShowReceivedVolumesCommand.ExecuteAsync(slot);
        try
        {
            await observed.PageHeld.Task.WaitAsync(TimeSpan.FromSeconds(15));
            mobile.Navigation.NavigateToRoot(new ConnectViewModel(mobile));
        }
        finally { observed.ReleasePage.TrySetResult(); }
        await late;
        Assert.Empty(vm.ReceivedVolumes);
        Assert.Null(vm.SelectedReceivedVolume);
        Assert.Empty(vm.ReceivedOwnerCard);
        Assert.Empty(vm.ReceivedOwnerFingerprint);
        Assert.Empty(vm.CertifiedReceivedVolume);
    }

    private sealed class HoldMobileReceivedEnvelope(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool HoldNext { get; set; }
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = await base.SendAsync(request, ct);
            if (!HoldNext || request.RequestUri?.AbsolutePath.EndsWith("/key-envelope", StringComparison.Ordinal) != true)
                return response;
            HoldNext = false;
            try
            {
                response.EnsureSuccessStatusCode();
                Entered.TrySetResult();
                await Release.Task.WaitAsync(TimeSpan.FromSeconds(20));
                return response;
            }
            catch { response.Dispose(); throw; }
        }
    }
}
