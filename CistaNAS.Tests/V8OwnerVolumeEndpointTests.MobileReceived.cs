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

    private static async Task VerifyMobileReceivedPreviewAsync(Uri origin, string token, Guid deployment,
        V8SlotSignerPin recipient, V8SlotSignerPin owner, V8ContactIdentityCard ownerCard,
        Guid slotId, Guid fileId, Guid unsignedFileId, string password, byte[] expected, Func<HttpMessageHandler> transport,
        Guid? videoFileId = null, string? mp4Fixture = null)
    {
        using var heldProof = new HoldMobileReceivedProof(transport());
        var viewer = new RecordingFileViewer();
        using var mobile = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), viewer);
        mobile.Session.ConfigureServer(origin.AbsoluteUri);
        mobile.Session.SetToken(token);
        using var vm = new V8ReceiverSlotsViewModel(mobile, () =>
            new V8EnrollmentSession(mobile.Session, origin, mobile.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, heldProof)));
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
        var slot = Assert.Single(vm.Slots, x => x.SlotId == slotId);
        await vm.ShowReceivedVolumesCommand.ExecuteAsync(slot);
        vm.SelectedReceivedVolume = Assert.Single(vm.ReceivedVolumes);
        vm.ReceivedOwnerAccount = owner.UserId;
        vm.ReceivedOwnerFingerprint = owner.Fingerprint;
        vm.ReceivedOwnerCard = JsonSerializer.Serialize(ownerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        await vm.CertifyReceivedVolumeCommand.ExecuteAsync(null);
        Assert.True(vm.HasCertifiedSelection, vm.Error);
        await vm.RefreshReceivedFilesCommand.ExecuteAsync(null);

        vm.SelectedReceivedFile = Assert.Single(vm.ReceivedFiles, row => row.FileId == unsignedFileId);
        vm.ReceivedPreviewPassword = password;
        await vm.OpenReceivedPreviewCommand.ExecuteAsync(null);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewPassword);
        Assert.Empty(vm.ReceivedPreview);
        Assert.Equal(0, heldProof.ChunkRequests);

        var row = Assert.Single(vm.ReceivedFiles, candidate => candidate.FileId == fileId);
        Assert.Equal(2L, row.Generation);
        vm.SelectedReceivedFile = row;
        vm.ReceivedPreviewPassword = password + "!";
        await vm.OpenReceivedPreviewCommand.ExecuteAsync(null);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewPassword);
        Assert.Empty(vm.ReceivedPreview);
        Assert.Equal(0, heldProof.ChunkRequests);

        vm.ReceivedPreviewPassword = password;
        await vm.OpenReceivedPreviewCommand.ExecuteAsync(null);
        Assert.True(vm.HasReceivedPreview, vm.Error ?? vm.ReceivedPreviewStatus);
        Assert.Equal(System.Text.Encoding.UTF8.GetString(expected), vm.ReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewPassword);
        Assert.Equal(2, heldProof.ChunkRequests);
        vm.ClearReceivedPreviewCommand.Execute(null);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreview);

        // Storing a slot item in an optional vault never unlocks preview by itself.
        using var vaultSession = new CistaNasV8SigningIdentityClient(origin, token, transport());
        const string vaultPassphrase = "isolated-mobile-preview-vault-passphrase";
        vm.ReceivedPreviewVaultPassphrase = vaultPassphrase;
        await vm.OpenReceivedPreviewWithVaultCommand.ExecuteAsync(null);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewVaultPassphrase);
        Assert.Equal(2, heldProof.ChunkRequests);

        var disabled = Assert.IsType<V8VaultConsentSnapshot>(
            await vaultSession.GetVaultConsentAsync(deployment, recipient.UserId));
        Assert.False(disabled.Enabled);
        var consent = Assert.IsType<V8VaultConsentSnapshot>(
            await vaultSession.SetAndVerifyVaultConsentAsync(disabled, true));
        byte[] vaultPassword = System.Text.Encoding.UTF8.GetBytes(vaultPassphrase);
        byte[] slotSecret = System.Text.Encoding.UTF8.GetBytes(password);
        try
        {
            Assert.Equal(V8VaultEnvelopeWrite.Written, await vaultSession.SaveVaultEntryAsync(consent, vaultPassword,
                new(V8VaultSecretKind.Slot, Guid.NewGuid(), slotSecret), false));
            vm.ReceivedPreviewVaultPassphrase = vaultPassphrase;
            await vm.OpenReceivedPreviewWithVaultCommand.ExecuteAsync(null);
            Assert.False(vm.HasReceivedPreview);
            Assert.Empty(vm.ReceivedPreviewVaultPassphrase);
            Assert.Equal(2, heldProof.ChunkRequests);

            Assert.Equal(V8VaultEnvelopeWrite.Written, await vaultSession.SaveVaultEntryAsync(consent, vaultPassword,
                new(V8VaultSecretKind.Slot, slotId, slotSecret), false));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(vaultPassword);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(slotSecret);
        }

        vm.ReceivedPreviewVaultPassphrase = vaultPassphrase + "!";
        await vm.OpenReceivedPreviewWithVaultCommand.ExecuteAsync(null);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewVaultPassphrase);
        Assert.Equal(2, heldProof.ChunkRequests);

        vm.ReceivedPreviewVaultPassphrase = vaultPassphrase;
        await vm.OpenReceivedPreviewWithVaultCommand.ExecuteAsync(null);
        Assert.True(vm.HasReceivedPreview, vm.Error ?? vm.ReceivedPreviewStatus);
        Assert.Equal(System.Text.Encoding.UTF8.GetString(expected), vm.ReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewVaultPassphrase);
        Assert.Empty(vm.ReceivedPreviewPassword);
        Assert.Equal(4, heldProof.ChunkRequests);

        if (videoFileId is Guid videoId && mp4Fixture is not null)
        {
            var videoRow = Assert.Single(vm.ReceivedFiles, candidate => candidate.FileId == videoId);
            byte[] expectedVideo = await File.ReadAllBytesAsync(mp4Fixture);
            vm.SelectedReceivedFile = videoRow;
            Assert.True(vm.HasReceivedVideoCandidate);
            vm.ReceivedPreviewPassword = password + "!";
            await vm.OpenReceivedVideoCommand.ExecuteAsync(null);
            Assert.Empty(viewer.Launched);
            Assert.Empty(vm.ReceivedPreviewPassword);

            for (int attempt = 0; attempt < 2; attempt++)
            {
                vm.ReceivedPreviewPassword = password;
                await vm.OpenReceivedVideoCommand.ExecuteAsync(null);
                Assert.Equal(attempt + 1, viewer.Launched.Count);
                Assert.Contains("署名を照合済み", vm.ReceivedPreviewStatus);
                Assert.Empty(vm.ReceivedPreviewPassword);
                var content = viewer.Launched[attempt];
                Assert.Equal("video/mp4", content.MimeType);
                Assert.Equal(expectedVideo.LongLength, content.Length);
                byte[] actual = new byte[expectedVideo.Length];
                for (int offset = 0; offset < actual.Length;)
                {
                    int count = await content.ReadAsync(offset, actual.AsMemory(offset));
                    Assert.True(count > 0);
                    offset += count;
                }
                Assert.Equal(System.Security.Cryptography.SHA256.HashData(expectedVideo),
                    System.Security.Cryptography.SHA256.HashData(actual));
                byte[] back = new byte[64];
                Assert.Equal(64, await content.ReadAsync(0, back));
                Assert.Equal(expectedVideo[..64], back);
                if (attempt == 0) content.Dispose(); // native viewer owns close
                else vm.ClearReceivedPreviewCommand.Execute(null);
                Assert.True(content.Cancellation.IsCancellationRequested);
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => content.ReadAsync(0, back).AsTask());
            }
            Console.WriteLine($"V8_MOBILE_VIDEO_MANAGED_REOPEN FULL_SHA={Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(expectedVideo))} OPENS=2 CLOSED");
            vm.SelectedReceivedFile = row;
        }
        int chunksBeforeStale = heldProof.ChunkRequests;
        heldProof.HoldNext = true;
        vm.ReceivedPreviewVaultPassphrase = vaultPassphrase;
        var stale = vm.OpenReceivedPreviewWithVaultCommand.ExecuteAsync(null);
        try
        {
            await heldProof.Entered.Task.WaitAsync(TimeSpan.FromSeconds(15));
            mobile.Navigation.NavigateToRoot(new ConnectViewModel(mobile));
        }
        finally { heldProof.Release.TrySetResult(); }
        await stale;
        Assert.Equal(chunksBeforeStale, heldProof.ChunkRequests);
        Assert.False(vm.HasReceivedPreview);
        Assert.Empty(vm.ReceivedPreview);
        Assert.Empty(vm.ReceivedPreviewPassword);
        Assert.Empty(vm.ReceivedPreviewVaultPassphrase);
        Assert.Null(vm.SelectedReceivedFile);
    }

    private sealed class HoldMobileReceivedProof(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool HoldNext { get; set; }
        public int ChunkRequests { get; private set; }
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri?.AbsolutePath ?? "";
            if (path.Contains("/chunks/", StringComparison.Ordinal)) ChunkRequests++;
            var response = await base.SendAsync(request, ct);
            if (!HoldNext || !path.EndsWith("/owner-proof", StringComparison.Ordinal)) return response;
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
