using System.Net;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Abstractions;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8NormalReadProgramFact]
    public Task NormalHttpsWriterMobileForwardOnlyUploadReplacementAndRecovery()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true,
            initialCloseOnly: true, resolvedStreams: true, normalHttpsWriterProgram: true,
            normalMobile: UseMobileStreamAsync);

    private static async Task<NormalMobileStreamResult> UseMobileStreamAsync(NormalMobileStreamCase fixture)
    {
        const string name = "mobile-ordinary-stream.bin";
        string volumePassword = Encoding.UTF8.GetString(fixture.VolumePassword);
        string communication = Encoding.UTF8.GetString(fixture.CommunicationPassword);
        using var observed = new MobileStreamFinalLoss(fixture.Transport());
        using var mobile = new AppServices(new NoSavedKeys(), new VolatileSettings(), new NoFileViewer());
        mobile.Session.ConfigureServer(fixture.Origin.AbsoluteUri);
        mobile.Session.SetToken(fixture.Token);
        using var vm = new V8OwnerVolumesViewModel(mobile, () => new V8EnrollmentSession(mobile.Session,
            fixture.Origin, mobile.Session.AuthenticationVersion, new CistaNasV8SigningIdentityClient(fixture.Origin, fixture.Token, observed)));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.PropertyChanged += (_, args) => { if (args.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult(); };
        mobile.Navigation.NavigateToRoot(vm);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), fixture.Stop);
        Assert.True(vm.Available, vm.Error);
        Assert.False(vm.IsReadOnly);
        Assert.True(vm.IsControlReadOnly);
        vm.Deployment = fixture.Deployment.ToString("D"); vm.Fingerprint = fixture.Pin.Fingerprint;
        await vm.ConfirmPinCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound, vm.Error);
        Assert.Contains(fixture.Volume, vm.VolumeIds);
        vm.SelectedId = fixture.Volume;
        int originalWrites = observed.Posts;
        var wrong = new ForwardProvider(new byte[5 * 1024 * 1024 + 1]);
        vm.FilePassword = "synthetic wrong volume password"; vm.FileSigningPassword = communication;
        await vm.PrepareFileAsync(_ => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(wrong, wrong.Length, name)));
        Assert.False(vm.HasFileDraft, vm.FileStatus);
        Assert.True(wrong.Closed); Assert.Equal(0, wrong.BytesRead); Assert.Equal(originalWrites, observed.Posts);

        V8PinnedReadScope? previous = null;
        byte[] oracle = [];
        for (int generation = 1; generation <= 3; generation++)
        {
            int size = (generation == 1 ? 6 : generation == 2 ? 7 : 5) * 1024 * 1024 + generation * 19;
            oracle = Enumerable.Range(0, size).Select(i => (byte)(i * (29 + generation * 2) + generation)).ToArray();
            if (generation > 1)
            {
                vm.FilePassword = volumePassword;
                await vm.ListExistingFilesCommand.ExecuteAsync(null);
                var choice = Assert.Single(vm.ExistingFiles.Where(e => e.Path == name));
                Assert.Equal(previous, choice.Scope);
                vm.SelectedExistingFile = choice;
            }
            var provider = new ForwardProvider(oracle);
            var picker = new ClosingPicker();
            vm.FilePassword = volumePassword; vm.FileSigningPassword = communication;
            int posts = observed.Posts;
            Task<V8OwnerVolumesViewModel.FileSource?> Pick(CancellationToken _) =>
                Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(provider, oracle.LongLength, name, picker));
            if (generation == 1) await vm.PrepareFileAsync(Pick); else await vm.PrepareReplacementAsync(Pick);
            Assert.True(vm.HasFileDraft, vm.FileStatus);
            Assert.Equal(posts, observed.Posts);
            Assert.Equal(0, provider.BytesRead);
            Assert.Empty(vm.FilePassword); Assert.Empty(vm.FileSigningPassword);
            // Twice lose a real accepted final receipt. A third user-requested
            // check must replay only the exact compact final, not source data.
            observed.FinalDigests.Clear(); observed.LoseFinals = generation is 1 or 3 ? 2 : 0;
            await vm.SaveFileCommand.ExecuteAsync(null);
            Assert.True(provider.Closed); Assert.True(picker.Closed);
            Assert.Equal(oracle.LongLength, provider.BytesRead);
            Assert.InRange(provider.MaxRead, 1, 1024 * 1024);
            if (generation is 1 or 3)
            {
                Assert.True(vm.HasFileDraft, vm.FileStatus);
                Assert.Contains("同じ確定要求", vm.FileStatus);
                Assert.Equal(2, observed.FinalDigests.Count);
                int stages = observed.Stages, begins = observed.Begins;
                await vm.SaveFileCommand.ExecuteAsync(null);
                Assert.Equal(stages, observed.Stages); Assert.Equal(begins, observed.Begins);
                Assert.Equal(3, observed.FinalDigests.Count);
                Assert.Single(observed.FinalDigests.Distinct());
                Console.WriteLine($"V8_NORMAL_MOBILE_STREAM_EXACT_FINAL_REPLAY G{generation} STAGES_UNCHANGED");
            }
            Assert.False(vm.HasFileDraft, vm.FileStatus);
            vm.FilePassword = volumePassword;
            await vm.ListExistingFilesCommand.ExecuteAsync(null);
            var saved = Assert.Single(vm.ExistingFiles.Where(e => e.Path == name));
            Assert.Equal(generation, saved.Scope.ContentGeneration);
            if (previous is not null) Assert.Equal(previous.File, saved.Scope.File);
            previous = saved.Scope;
            Console.WriteLine($"V8_NORMAL_MOBILE_STREAM_PROVIDER G{generation} BYTES={oracle.Length} MAX_READ={provider.MaxRead} SHA={Convert.ToHexString(SHA256.HashData(oracle))}");
        }
        // A prepared source is still untransferred when a login ends, and
        // disposal clears the provider and both passphrases instead of writing.
        vm.SelectedExistingFile = Assert.Single(vm.ExistingFiles.Where(e => e.Path == name));
        var abandoned = new ForwardProvider(oracle);
        var abandonedPicker = new ClosingPicker();
        vm.FilePassword = volumePassword; vm.FileSigningPassword = communication;
        await vm.PrepareReplacementAsync(_ => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(abandoned, oracle.Length, name, abandonedPicker)));
        Assert.True(vm.HasFileDraft, vm.FileStatus);
        int beforeLogout = observed.Posts;
        mobile.ClearSession();
        using (var cleared = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop))
        {
            cleared.CancelAfter(TimeSpan.FromSeconds(10));
            while (!abandoned.Closed || vm.HasFileDraft) await Task.Delay(25, cleared.Token);
        }
        Assert.True(abandoned.Closed); Assert.True(abandonedPicker.Closed);
        Assert.False(vm.HasFileDraft); Assert.Empty(vm.FilePassword); Assert.Empty(vm.FileSigningPassword);
        Assert.Equal(0, abandoned.BytesRead); Assert.Equal(beforeLogout, observed.Posts);
        Console.WriteLine("V8_NORMAL_MOBILE_STREAM_LOGOUT_PROVIDER_CLOSED_NO_POST");
        return new(name, previous!, oracle);
    }

    private sealed class MobileStreamFinalLoss(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal int Posts, Begins, Stages, LoseFinals;
        internal List<string> FinalDigests { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            bool writer = request.Method == HttpMethod.Post && path.StartsWith("/api/v8/owner/resolved-", StringComparison.Ordinal);
            bool final = writer && path.EndsWith("/final-compact", StringComparison.Ordinal);
            if (writer)
            {
                Posts++;
                if (path.EndsWith("/begin", StringComparison.Ordinal)) Begins++;
                if (path.Contains("/stage/", StringComparison.Ordinal)) Stages++;
                if (final) FinalDigests.Add(Convert.ToHexString(SHA256.HashData(await request.Content!.ReadAsByteArrayAsync(cancellationToken))));
            }
            var reply = await base.SendAsync(request, cancellationToken);
            if (final && LoseFinals > 0 && reply.IsSuccessStatusCode)
            {
                LoseFinals--; reply.Dispose();
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost mobile exact final response.");
            }
            return reply;
        }
    }

    private sealed class ForwardProvider(byte[] bytes) : Stream
    {
        private int offset;
        internal bool Closed { get; private set; }
        internal long BytesRead => offset;
        internal int MaxRead { get; private set; }
        public override bool CanRead => !Closed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => bytes.LongLength;
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Closed, this); cancellationToken.ThrowIfCancellationRequested();
            MaxRead = Math.Max(MaxRead, buffer.Length);
            int count = Math.Min(buffer.Length, bytes.Length - offset);
            bytes.AsMemory(offset, count).CopyTo(buffer); offset += count;
            return ValueTask.FromResult(count);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("Forward async provider only.");
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { Closed = true; base.Dispose(disposing); }
    }
    private sealed class ClosingPicker : IDisposable { internal bool Closed; public void Dispose() => Closed = true; }
    private sealed class NoSavedKeys : ISecureKeyStore
    {
        public byte[]? Load(string name) => null;
        public bool Exists(string name) => false;
        public void Delete(string name) { }
        public void Save(string name, byte[] plaintext) => throw new InvalidOperationException("No persistent keys in this fixture.");
    }
    private sealed class VolatileSettings : IAppSettings
    {
        public string? ServerUrl => null;
        public string? ServerProfilesJson { get; set; }
        public string? Username { get; set; }
        public void Save() { }
    }
    private sealed class NoFileViewer : IFileViewerLauncher
    {
        public void Clear() { }
        public Task<bool> LaunchAsync(ReadOnlyFileContent content) => throw new NotSupportedException();
    }
}
