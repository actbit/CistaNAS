using System.Net;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
    private static async Task VerifyMobileOwnerVolumesAsync(Uri origin, string token, Guid deployment,
        string owner, string fingerprint, Func<HttpMessageHandler> transport, string password, byte[] communicationPassword,
        HttpClient independentFiles)
    {
        using var observed = new MobileOwnerCreateReplyLoss(transport());
        using var mobile = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        mobile.Session.ConfigureServer(origin.AbsoluteUri);
        mobile.Session.SetToken(token);
        using var vm = new V8OwnerVolumesViewModel(mobile, () =>
            new V8EnrollmentSession(mobile.Session, origin, mobile.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, observed)));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult();
        };
        mobile.Navigation.NavigateToRoot(vm);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(vm.Available, vm.Error);
        vm.Deployment = deployment.ToString("D");
        vm.Fingerprint = (fingerprint[0] == '0' ? "1" : "0") + fingerprint[1..];
        await vm.ConfirmPinCommand.ExecuteAsync(null);
        Assert.False(vm.IsBound);
        Assert.Empty(vm.VolumeIds);
        vm.Fingerprint = fingerprint;
        await vm.ConfirmPinCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound, vm.Error);

        vm.Password = password;
        vm.Confirmation = "wrong-synthetic-confirmation";
        await vm.PrepareCommand.ExecuteAsync(null);
        Assert.False(vm.HasDraft);
        Assert.Empty(vm.Password);
        Assert.Empty(vm.Confirmation);
        vm.Password = vm.Confirmation = password;
        await vm.PrepareCommand.ExecuteAsync(null);
        Assert.True(vm.HasDraft, vm.Error);
        Assert.Equal(0, observed.Writes);
        Assert.Empty(vm.Password);
        Assert.Empty(vm.Confirmation);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.True(vm.HasDraft);
        Assert.Equal(1, observed.Writes);
        var newId = Assert.IsType<Guid>(observed.VolumeId);
        Assert.DoesNotContain(newId, vm.VolumeIds);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.False(vm.HasDraft, vm.Error);
        Assert.Equal((Guid?)newId, vm.SelectedId);
        Assert.Contains(newId, vm.VolumeIds);
        Assert.Equal(2, observed.Writes);
        await vm.VerifySelectedCommand.ExecuteAsync(null);
        Assert.Contains("未マウント", vm.Status);
        using var independent = new CistaNasV8SigningIdentityClient(origin, token, transport());
        var state = Assert.IsType<V8OwnSigningIdentity>(await independent.GetOwnAsync());
        var bound = independent.BindOwnerVolumes(state, deployment, new(owner, fingerprint));
        var volume = Assert.IsType<V8OwnOwnerVolume>(await independent.ReadOwnOwnerVolumeAsync(bound, newId));
        byte[] entered = System.Text.Encoding.UTF8.GetBytes(password);
        try
        {
            using var opened = CistaNAS.Shared.Crypto.V8.V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, entered);
            Assert.Equal(32, opened.Borrow().Length);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(entered); }
        string communication = System.Text.Encoding.UTF8.GetString(communicationPassword);
        const string selectedName = "mobile-selected-root.bin";
        observed.HideSaveCapability = true;
        vm.FileSigningPassword = communication;
        vm.FilePassword = password;
        bool pickerOpened = false;
        await vm.PrepareFileAsync(_ =>
        {
            pickerOpened = true;
            return Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(null);
        });
        Assert.False(pickerOpened);
        Assert.False(vm.HasFileDraft);
        Assert.Empty(vm.FilePassword);
        Assert.Contains("利用できません", vm.FileStatus);
        Assert.Equal(2, observed.Writes);
        observed.HideSaveCapability = false;
        vm.FileSigningPassword = communication;

        byte[] sample = Enumerable.Range(0, 1024 * 1024 + 37).Select(i => (byte)(i % 251)).ToArray();
        vm.FilePassword = password;
        await vm.PrepareFileAsync(_ => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(null));
        Assert.False(vm.HasFileDraft);
        Assert.Empty(vm.FilePassword);
        Assert.Contains("取り消しました", vm.FileStatus);

        Task<V8OwnerVolumesViewModel.FileSource?> Pick(CancellationToken _)
            => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(new MemoryStream(sample), sample.Length, selectedName));
        vm.FilePassword = "wrong-synthetic-file-password";
        vm.FileSigningPassword = communication;
        await vm.PrepareFileAsync(Pick);
        Assert.False(vm.HasFileDraft);
        Assert.Empty(vm.FilePassword);
        Assert.Equal((0, 0, 0), (observed.Admissions, observed.Chunks, observed.Commits));
        vm.FilePassword = password;
        vm.FileSigningPassword = "wrong-synthetic-communication-password";
        await vm.PrepareFileAsync(Pick);
        Assert.False(vm.HasFileDraft);
        Assert.Empty(vm.FileSigningPassword);
        Assert.Equal((0, 0, 0), (observed.Admissions, observed.Chunks, observed.Commits));

        vm.FilePassword = password;
        vm.FileSigningPassword = communication;
        await vm.PrepareFileAsync(Pick);
        Assert.True(vm.HasFileDraft, vm.FileStatus);
        Assert.Empty(vm.FilePassword);
        Assert.Empty(vm.FileSigningPassword);
        Assert.Contains(selectedName, vm.FilePrepared);
        Assert.Equal((0, 0, 0), (observed.Admissions, observed.Chunks, observed.Commits));
        await vm.SaveFileCommand.ExecuteAsync(null);
        Assert.True(vm.HasFileDraft, vm.FileStatus);
        Assert.Equal((1, 2, 1), (observed.Admissions, observed.Chunks, observed.Commits));
        await vm.SaveFileCommand.ExecuteAsync(null);
        Assert.False(vm.HasFileDraft, vm.FileStatus);
        Assert.Contains("共有用署名の保存を確認", vm.FileStatus);
        Assert.Equal((1, 2, 2), (observed.Admissions, observed.Chunks, observed.Commits));
        var fileId = Assert.IsType<Guid>(observed.FileId);
        byte[] readPassword = System.Text.Encoding.UTF8.GetBytes(password);
        try
        {
            using var independentKey = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, readPassword);
            byte[] key = independentKey.Borrow().ToArray();
            try
            {
                using var readLife = new CancellationTokenSource();
                var names = Assert.IsType<V8VerifiedNamespace>(await independent.ListVerifiedOwnerNamespaceAsync(
                    bound, state.Enrollment!.Card, newId, volume.Scope.KeyEpoch, key, readLife.Token));
                Assert.Equal(new V8PinnedReadScope(new(deployment, newId, fileId, volume.Scope.KeyEpoch), 1),
                    Assert.Single(names.Entries.Where(e => e.RelativePath == selectedName)).FileScope);
                var fetched = new List<int>();
                using var reader = await OpenVerifiedReaderAsync(independentFiles,
                    $"/api/v8/owner/volumes/{newId:D}/files/{fileId:D}",
                    new(deployment, newId, fileId, volume.Scope.KeyEpoch), 1, key, fetched, readLife.Token);
                Assert.Equal(sample.LongLength, reader.Length);
                byte[] all = new byte[sample.Length];
                for (int offset = 0; offset < all.Length;)
                {
                    int wanted = Math.Min(V8PinnedFileReader.MaxReadBytes, all.Length - offset);
                    Assert.Equal(wanted, await reader.ReadAsync(offset, all.AsMemory(offset, wanted)));
                    offset += wanted;
                }
                Assert.Equal(sample, all);
                Assert.Equal(SHA256.HashData(sample), SHA256.HashData(all));
                Assert.Equal(new[] { 0, 1 }, fetched.Distinct().Order().ToArray());
                Assert.Equal(0, await reader.ReadAsync(all.Length, new byte[1]));
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        finally { CryptographicOperations.ZeroMemory(readPassword); }
        Console.WriteLine("Mobile V8 owner file save: cancel, no early writes, commit-only retry, full byte readback.");
        // Owner-side ordinary preview uses the same real HTTPS namespace and
        // pinned descriptor/chunk reader, without needing a writer capability.
        const string noteName = "mobile-owner-note.txt";
        const string noteText = "V8 owner preview: generated local note.\n署名付きの内容";
        byte[] note = System.Text.Encoding.UTF8.GetBytes(noteText);
        byte[] ownerPassword = System.Text.Encoding.UTF8.GetBytes(password);
        using var previewLife = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            using var body = new MemoryStream(note, writable: false);
            var noteDraft = await independent.PrepareNamedOwnerRootFileAsync(bound, volume,
                noteName, body, note.Length, ownerPassword, communicationPassword, previewLife.Token);
            await independent.BeginOwnerFileSaveAsync(bound, noteDraft, previewLife.Token);
            for (int ordinal = 0; ordinal < noteDraft.ChunkCount; ordinal++)
                await independent.StageOwnerFileChunkAsync(bound, noteDraft, ordinal, previewLife.Token);
            Assert.Equal(1L, (await independent.CommitOwnerFileSaveAsync(bound, noteDraft, previewLife.Token)).Generation);

            observed.HideSaveCapability = true;
            vm.FilePassword = password;
            await vm.ListExistingFilesCommand.ExecuteAsync(null);
            Assert.Empty(vm.FilePassword);
            var noteChoice = Assert.Single(vm.ExistingFiles, x => x.Path == noteName);
            var largeChoice = Assert.Single(vm.ExistingFiles, x => x.Path == selectedName);
            Assert.Equal(1, noteChoice.Scope.ContentGeneration);
            vm.SelectedExistingFile = largeChoice;
            vm.OwnerPreviewPassword = password;
            await vm.OpenOwnerPreviewCommand.ExecuteAsync(null);
            Assert.False(vm.HasOwnerPreview);
            Assert.Contains("64 KiB", vm.OwnerPreviewStatus);
            Assert.Empty(vm.OwnerPreviewPassword);

            vm.SelectedExistingFile = noteChoice;
            vm.PreviewBudget.SetLimits(new CistaNAS.Shared.Media.BufferedPreviewLimits(TextKiB: 1));
            vm.OwnerPreviewPassword = password;
            await vm.OpenOwnerPreviewCommand.ExecuteAsync(null);
            Assert.True(vm.HasOwnerPreview, vm.OwnerPreviewStatus);
            Assert.Equal(noteText, vm.OwnerPreview);
            Assert.Equal(note.Length * 5L, vm.PreviewBudget.ReservedBytes);
            Assert.Equal(SHA256.HashData(note), SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(vm.OwnerPreview)));
            Assert.Empty(vm.OwnerPreviewPassword);
            vm.ClearOwnerPreviewCommand.Execute(null);
            Assert.False(vm.HasOwnerPreview);
            Assert.Empty(vm.OwnerPreview);
            Assert.Equal(0L, vm.PreviewBudget.ReservedBytes);
            vm.PreviewBudget.SetLimits(CistaNAS.Shared.Media.BufferedPreviewLimits.MobileDefault);

            vm.OwnerPreviewPassword = password;
            await vm.OpenOwnerPreviewCommand.ExecuteAsync(null);
            Assert.True(vm.HasOwnerPreview, vm.OwnerPreviewStatus);
            vm.SelectedExistingFile = largeChoice;
            Assert.False(vm.HasOwnerPreview);
            Assert.Empty(vm.OwnerPreview);
            vm.SelectedExistingFile = noteChoice;

            // An ordinary save in a separate client creates a new generation.
            // The old selection must not silently follow it.
            byte[] latest = "generated second owner note"u8.ToArray();
            using var latestBody = new MemoryStream(latest, writable: false);
            var replacement = await independent.PrepareOwnerFileFromStreamAsync(bound, volume, noteDraft.File,
                Guid.NewGuid(), 1, latestBody, latest.Length, ownerPassword, previewLife.Token);
            replacement = independent.SignPreparedOwnerFileSave(bound, replacement, communicationPassword, previewLife.Token);
            await independent.BeginOwnerFileSaveAsync(bound, replacement, previewLife.Token);
            for (int ordinal = 0; ordinal < replacement.ChunkCount; ordinal++)
                await independent.StageOwnerFileChunkAsync(bound, replacement, ordinal, previewLife.Token);
            Assert.Equal(2L, (await independent.CommitOwnerFileSaveAsync(bound, replacement, previewLife.Token)).Generation);
            vm.OwnerPreviewPassword = password;
            await vm.OpenOwnerPreviewCommand.ExecuteAsync(null);
            Assert.False(vm.HasOwnerPreview);
            Assert.Empty(vm.OwnerPreview);
            Assert.Contains("一覧を再取得", vm.OwnerPreviewStatus);
            vm.FilePassword = password;
            await vm.ListExistingFilesCommand.ExecuteAsync(null);
            vm.SelectedExistingFile = Assert.Single(vm.ExistingFiles, x => x.Path == noteName);
            Assert.Equal(2L, vm.SelectedExistingFile.Scope.ContentGeneration);
            vm.OwnerPreviewPassword = password;
            await vm.OpenOwnerPreviewCommand.ExecuteAsync(null);
            Assert.True(vm.HasOwnerPreview, vm.OwnerPreviewStatus);
            Assert.Equal("generated second owner note", vm.OwnerPreview);
            Assert.Equal((1, 2, 2), (observed.Admissions, observed.Chunks, observed.Commits));
            Console.WriteLine($"V8_MOBILE_OWNER_TEXT_PREVIEW_HTTPS FULL_SHA {Convert.ToHexString(SHA256.HashData(latest))} GENERATION=2 NO_PREVIEW_WRITES");

            // Generated PNG uses the same signed owner list and real pinned HTTPS
            // bytes. The Android view uses the existing bounded product decoder;
            // this hosted mobile-core fixture verifies byte and decode hand-off.
            const string imageName = "mobile-owner-image.png";
            using var generated = new SkiaSharp.SKBitmap(13, 7);
            generated.Erase(SkiaSharp.SKColors.Teal);
            using var encoded = generated.Encode(SkiaSharp.SKEncodedImageFormat.Png, 100);
            byte[] png = encoded.ToArray();
            using var imageBody = new MemoryStream(png, writable: false);
            var imageDraft = await independent.PrepareNamedOwnerRootFileAsync(bound, volume,
                imageName, imageBody, png.Length, ownerPassword, communicationPassword, previewLife.Token);
            await independent.BeginOwnerFileSaveAsync(bound, imageDraft, previewLife.Token);
            for (int ordinal = 0; ordinal < imageDraft.ChunkCount; ordinal++)
                await independent.StageOwnerFileChunkAsync(bound, imageDraft, ordinal, previewLife.Token);
            Assert.Equal(1L, (await independent.CommitOwnerFileSaveAsync(bound, imageDraft, previewLife.Token)).Generation);

            vm.FilePassword = password;
            await vm.ListExistingFilesCommand.ExecuteAsync(null);
            var imageChoice = Assert.Single(vm.ExistingFiles, x => x.Path == imageName);
            vm.SelectedExistingFile = imageChoice;
            Assert.True(vm.HasNamedOwnerImage);
            vm.OwnerPreviewPassword = password;
            SkiaSharp.SKBitmap? visible = null;
            try
            {
                await vm.OpenOwnerImagePreviewAsync(bytes =>
                {
                    Assert.Equal(SHA256.HashData(png), SHA256.HashData(bytes));
                    return Assert.IsType<SkiaSharp.SKBitmap>(SkiaSharp.SKBitmap.Decode(bytes));
                }, image => visible = Assert.IsType<SkiaSharp.SKBitmap>(image));
                Assert.True(vm.HasOwnerImage, vm.OwnerPreviewStatus);
                Assert.False(vm.HasOwnerPreview);
                Assert.Empty(vm.OwnerPreviewPassword);
                Assert.NotNull(visible);
                Assert.Equal((13, 7), (visible.Width, visible.Height));
                Assert.Equal(SkiaSharp.SKColors.Teal, visible.GetPixel(0, 0));
                vm.SelectedExistingFile = Assert.Single(vm.ExistingFiles, x => x.Path == noteName);
                Assert.False(vm.HasNamedOwnerImage);
                Assert.False(vm.HasOwnerImage);
                Assert.Empty(vm.OwnerPreviewPassword);
                Assert.Equal((1, 2, 2), (observed.Admissions, observed.Chunks, observed.Commits));
                Console.WriteLine($"V8_MOBILE_OWNER_IMAGE_PREVIEW_HTTPS FULL_SHA {Convert.ToHexString(SHA256.HashData(png))} SIZE=13x7 SELECTION_CLEARED");
            }
            finally { visible?.Dispose(); }

        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerPassword);
            observed.HideSaveCapability = false;
        }
        await VerifyZeroLengthOwnerFileAsync(independent, bound, volume, password, independentFiles);
        mobile.Navigation.NavigateToRoot(new ConnectViewModel(mobile));
        Assert.Empty(vm.FileStatus);
        Assert.False(vm.HasOwnerPreview);
        Assert.False(vm.HasOwnerImage);
        Assert.Empty(vm.OwnerPreview);
        Assert.Empty(vm.OwnerPreviewPassword);
        Assert.Empty(vm.VolumeIds);
        Assert.Empty(vm.Fingerprint);
        Assert.Null(vm.SelectedId);
        Assert.False(vm.Available);
    }

    private static async Task VerifyZeroLengthOwnerFileAsync(CistaNasV8SigningIdentityClient writer,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, string password, HttpClient independentFiles)
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var token = lifetime.Token;
        var context = new V8FileDekContext(volume.Scope.DeploymentId, volume.Scope.VolumeId,
            Guid.NewGuid(), volume.Scope.KeyEpoch);
        string path = $"/api/v8/owner/volumes/{context.VolumeId:D}/files/{context.FileId:D}";
        byte[] secret = System.Text.Encoding.UTF8.GetBytes(password);
        byte[]? groupKey = null;
        try
        {
            using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, secret);
            groupKey = unlocked.Borrow().ToArray();
            byte[][] inputs = [[], [1, 2, 3, 4], []];
            for (int index = 0; index < inputs.Length; index++)
            {
                byte[] expected = inputs[index];
                using var source = new MemoryStream(expected, writable: false);
                var draft = await writer.PrepareOwnerFileFromStreamAsync(owner, volume, context, Guid.NewGuid(),
                    index, source, expected.Length, secret, token);
                Assert.Equal(1, draft.ChunkCount);
                using var localCommit = draft.Commit();
                using var outgoing = System.Text.Json.JsonDocument.Parse(await localCommit.ReadAsByteArrayAsync(token));
                byte[] localOpaque = outgoing.RootElement.GetProperty("plan").GetProperty("encryptedMetadata").GetBytesFromBase64();
                using var localChunk = draft.Chunk(0);
                Assert.Equal((long)(expected.Length + CistaNAS.Shared.Crypto.E2eeCrypto.SaltSize
                    + CistaNAS.Shared.Crypto.E2eeCrypto.ChunkOverhead), localChunk.Headers.ContentLength);
                await writer.BeginOwnerFileSaveAsync(owner, draft, token);
                await writer.StageOwnerFileChunkAsync(owner, draft, 0, token);
                var receipt = await writer.CommitOwnerFileSaveAsync(owner, draft, token);
                Assert.Equal(index + 1L, receipt.Generation);
                Assert.False(receipt.Replay);
                var repeated = await writer.CommitOwnerFileSaveAsync(owner, draft, token);
                Assert.Equal(receipt.Generation, repeated.Generation);
                Assert.True(repeated.Replay);

                var fetched = new List<int>();
                using var reader = await OpenVerifiedReaderAsync(independentFiles, path, context,
                    receipt.Generation, groupKey, fetched, token, signedOpaque: localOpaque, expectedChunkCount: 1);
                Assert.Equal(expected.LongLength, reader.Length);
                byte[] received = new byte[expected.Length];
                Assert.Equal(received.Length, await reader.ReadAsync(0, received, token));
                Assert.Equal(expected, received);
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(received));
                Assert.Equal(0, await reader.ReadAsync(received.Length, new byte[1], token));
                Assert.Equal(0, Assert.Single(fetched));
                if (index > 0)
                    await DeniedAsync(independentFiles, path + Query(index), HttpStatusCode.NotFound);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (groupKey is not null) CryptographicOperations.ZeroMemory(groupKey);
        }
        Console.WriteLine("V8 empty HTTPS create, nonempty replacement and truncate: independently authenticated full bytes and SHA, one committed chunk each.");
    }

    private sealed class MobileOwnerCreateReplyLoss(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public int Writes { get; private set; }
        public Guid? VolumeId { get; private set; }
        private byte[]? _initial;
        private byte[]? _commit;
        public bool HideSaveCapability { get; set; }
        public int Admissions { get; private set; }
        public int Chunks { get; private set; }
        public int Commits { get; private set; }
        public Guid? FileId { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri?.AbsolutePath;
            if (HideSaveCapability && request.Method == HttpMethod.Head
                && (path?.EndsWith("/named-file-save-capability", StringComparison.Ordinal) == true
                    || path?.EndsWith("/signed-file-save-capability", StringComparison.Ordinal) == true))
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            if (path?.Contains("/named-saves/", StringComparison.Ordinal) == true)
            {
                var result = await base.SendAsync(request, ct);
                if (path.EndsWith("/admission", StringComparison.Ordinal)) Admissions++;
                if (path.Contains("/chunks/", StringComparison.Ordinal)) Chunks++;
                if (!path.EndsWith("/commit", StringComparison.Ordinal)) return result;
                var commitBytes = await request.Content!.ReadAsByteArrayAsync(ct);
                if (++Commits == 1)
                {
                    using (result) Assert.Equal(HttpStatusCode.OK, result.StatusCode);
                    FileId = Guid.Parse(path.Split('/')[^4]);
                    _commit = commitBytes;
                    // The real server published, but an intermediary replaced the acknowledgement.
                    // A 4xx-looking response is not proof that the commit did not occur.
                    return new HttpResponseMessage(HttpStatusCode.BadRequest);
                }
                Assert.Equal(_commit, commitBytes);
                return result;
            }
            if (path?.EndsWith("/owner-proof", StringComparison.Ordinal) == true)
                throw new InvalidOperationException("Atomic save may not make a separate proof request.");
            if (request.Method != HttpMethod.Put || path?.StartsWith("/api/v8/owner/volumes/", StringComparison.Ordinal) != true)
                return await base.SendAsync(request, ct);
            var id = Guid.Parse(path.Split('/')[^1]);
            var bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            var response = await base.SendAsync(request, ct);
            if (++Writes == 1)
            {
                using (response) Assert.Equal(HttpStatusCode.Created, response.StatusCode);
                _initial = bytes;
                VolumeId = id;
                throw new HttpRequestException("Synthetic loss of the real HTTP201 response.");
            }
            Assert.Equal((Guid?)id, VolumeId);
            Assert.Equal(_initial, bytes);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return response;
        }
    }
}
