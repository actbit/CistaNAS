using Microsoft.Data.Sqlite;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation.Peers;
using Avalonia.Interactivity;
using Avalonia.Threading;
using System.Text;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using CistaNAS.Web.Api;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace CistaNAS.Tests;

using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

public sealed class V8WindowsDokanFactAttribute : FactAttribute
{
    public V8WindowsDokanFactAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Requires the Windows verified projection.";
    }
}

public sealed class V8AndroidOwnerUiFactAttribute : FactAttribute
{
    public V8AndroidOwnerUiFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR")))
            Skip = "Requires an explicitly approved dedicated Android emulator and fresh fixture directory.";
    }
}

public sealed class V8DokanManagedReadOnlyTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public Task ExistingOwnerSessionServesManagedCallbacksWithoutLoadingDokan(bool write, bool sequential)
        => RunFixtureAsync(write, sequential, normalWritable: false);

    [V8WindowsDokanFact]
    public Task NormalResolvedOwnerSessionManagedRandomCreateMoveDeleteAndReopen()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true);

    [V8WindowsDokanFact]
    [Trait("Category", "RequiresDokan")]
    public Task NormalResolvedOwnerSessionNativeDriverRandomCreateMoveDeleteAndReopen()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, nativeDokan: true);

    [V8WindowsDokanFact]
    [Trait("Category", "RequiresDokan")]
    public Task NormalResolvedOwnerSessionWindowsGuiMountsEditsDetachesAndReopens()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, nativeGui: true);

    [V8WindowsDokanFact]
    [Trait("Category", "RequiresDokan")]
    public Task NormalResolvedOwnerSessionWindowsMainConnectLoginMountEditsAndLogout()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, nativeGui: true, mainGui: true);

    [V8AndroidOwnerUiFact]
    public Task NormalResolvedAndroidOwnerUiUploadsAndReplacesThroughDocumentsUi()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true,
            androidUiDirectory: Environment.GetEnvironmentVariable("CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR"));

    [V8AndroidOwnerUiFact]
    public Task NormalResolvedAndroidOwnerUiNestedUploadsAndReplacesThroughDocumentsUi()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, androidNestedUpload: true,
            androidUiDirectory: Environment.GetEnvironmentVariable("CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR"));

    [V8AndroidOwnerUiFact]
    public Task NormalResolvedAndroidOwnerUiNamespaceMovesAndRemoves()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, androidNamespace: true,
            androidUiDirectory: Environment.GetEnvironmentVariable("CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR"));

    [V8WindowsDokanFact]
    public Task NormalResolvedOwnerSessionMobileNamespaceMovesAndRemoves()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, mobileNamespace: true);

    [V8WindowsDokanFact]
    public Task NormalResolvedOwnerSessionMobileUploadsDirectlyToNestedFolder()
        => RunFixtureAsync(write: false, sequential: false, normalWritable: true, mobileFolderUpload: true);

    private sealed class WriterFixtureApplication : Application { }

    private async Task RunFixtureAsync(bool write, bool sequential, bool normalWritable, bool nativeDokan = false,
        bool nativeGui = false, bool mainGui = false, string? androidUiDirectory = null, bool mobileNamespace = false, bool androidNamespace = false, bool mobileFolderUpload = false, bool androidNestedUpload = false)
    {
        const string owner = "v8-dokan-synthetic-owner", name = "dokan-ro-note.bin", pw = "Synthetic-dokan-Fixture-18!";
        using var lifecycle = new CancellationTokenSource();
        var root = Directory.CreateTempSubdirectory("qa-v8-dokan-managed-");
        string dbPath = Path.Combine(root.FullName, "catalog.sqlite");
        using var cert = CreateServerCertificate(Path.Combine(root.FullName, "test-public-ca.pem"));
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic owner phrase"u8.ToArray(),
            volumePass = "synthetic separately entered volume password"u8.ToArray();
        byte[] original = Enumerable.Range(0, 2 * 65536 + 19).Select(i => (byte)(i * 37 + 23)).ToArray();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var ownerPin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        V8PinnedReadScope? seededTarget = null, removedTarget = null;
        try
        {
            {
                await using var setupHost = BuildHttps(writes: true, createNamed: true);
                await using (var setup = setupHost.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync();
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Assert.True((await users.CreateAsync(new() { Id = owner, UserName = owner }, pw)).Succeeded);
                    var registry = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, owner, enrollment, default));
                }
                await setupHost.StartAsync();
                using var client = await LoginOwnerAsync(setupHost);
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateOwnerVolumeAsync(scope,
                    client.PrepareOwnerVolume(scope, volume, volumePass)));
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                using var input = new MemoryStream(original, writable: false);
                var draft = await client.PrepareNamedOwnerRootFileAsync(scope, vol, name, input, input.Length,
                    volumePass, phrase, lifecycle.Token, chunkSize: 65536);
                await client.BeginOwnerFileSaveAsync(scope, draft, lifecycle.Token);
                for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(scope, draft, i, lifecycle.Token);
                Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(scope, draft, lifecycle.Token)).Generation);
                seededTarget = new(draft.File, 2);
                if (androidNamespace)
                {
                    using var second = new MemoryStream(original, writable: false);
                    var extra = await client.PrepareNamedOwnerRootFileAsync(scope, vol, "qa-mobile-delete.bin", second, second.Length,
                        volumePass, phrase, lifecycle.Token, chunkSize: 65536);
                    await client.BeginOwnerFileSaveAsync(scope, extra, lifecycle.Token);
                    for (int i = 0; i < extra.ChunkCount; i++) await client.StageOwnerFileChunkAsync(scope, extra, i, lifecycle.Token);
                    Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(scope, extra, lifecycle.Token)).Generation);
                    removedTarget = new(extra.File, 1);
                }
                await setupHost.StopAsync();
            }
            if (androidUiDirectory is not null)
            {
                if (androidNamespace) await VerifyAndroidNamespaceUiAsync(androidUiDirectory);
                else await VerifyAndroidOwnerUiAsync(androidUiDirectory);
                return;
            }
            if (mobileFolderUpload)
            {
                await VerifyMobileFolderUploadAsync();
                return;
            }
            if (mobileNamespace)
            {
                await VerifyMobileNamespaceAsync();
                return;
            }
            if (normalWritable)
            {
                await VerifyNormalWritableAsync();
                return;
            }
            if (write && !sequential)
            {
                // Two separate signed path projections. Cleanup never publishes; only the explicit flush does.
                byte[] next = original[..^17].Select((b, offset) => (byte)(b ^ (offset % 211))).ToArray();
                string mountedPath = "\\" + name;
                await using (var writing = BuildHttps(writes: true))
                {
                    await writing.StartAsync();
                    using var client = await LoginOwnerAsync(writing);
                    var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                    var mode = DokanFileAccess.ReadData | DokanFileAccess.WriteData;
                    using var abandoned = await V8DokanReadOnlyFileSystem.OpenPrivateWriteFixtureAsync(client, scope, vol,
                        enrollment.Card, volumePass, mountedPath, _ => ValueTask.FromResult(volumePass.ToArray()),
                        _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    var edit = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, edit));
                    Assert.Equal(DokanResult.Success, abandoned.WriteFile(mountedPath, next, out int written, 0, edit));
                    Assert.Equal(next.Length, written);
                    abandoned.Cleanup(mountedPath, edit);
                    abandoned.CloseFile(mountedPath, edit);

                    using var commit = await V8DokanReadOnlyFileSystem.OpenPrivateWriteFixtureAsync(client, scope, vol,
                        enrollment.Card, volumePass, mountedPath, _ => ValueTask.FromResult(volumePass.ToArray()),
                        _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    var writer = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, writer));
                    Assert.Equal(DokanResult.SharingViolation, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead,
                        FileShare.Read, FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                    var previous = new byte[original.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, previous, out int oldCount, 0, writer));
                    Assert.Equal(original.Length, oldCount);
                    Assert.Equal(SHA256.HashData(original), SHA256.HashData(previous));
                    Console.WriteLine($"V8_DOKAN_CLEANUP_BASIS_SHA {Convert.ToHexString(SHA256.HashData(previous))}");
                    Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, next, out written, 0, writer));
                    Assert.Equal(next.Length, written);
                    Assert.Equal(DokanResult.Success, commit.SetEndOfFile(mountedPath, next.Length, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FindFiles("\\", out var refreshed, new CallbackInfo { IsDirectory = true }));
                    var refreshedFile = Assert.Single(refreshed);
                    Assert.Equal(name, refreshedFile.FileName);
                    Assert.Equal(next.LongLength, refreshedFile.Length);
                    Assert.Equal(DokanResult.Success, commit.GetFileInformation(mountedPath, out var refreshedStat, new CallbackInfo()));
                    Assert.Equal(next.LongLength, refreshedStat.Length);
                    // A post-flush edit is discarded by Close just like the first unflushed write.
                    Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, [99], out written, 0, writer));
                    commit.Cleanup(mountedPath, writer);
                    var reopened = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, reopened));
                    var sameSessionBytes = new byte[next.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, sameSessionBytes, out int freshCount, 0, reopened));
                    Assert.Equal(next.Length, freshCount);
                    Assert.Equal(SHA256.HashData(next), SHA256.HashData(sameSessionBytes));
                    commit.CloseFile(mountedPath, reopened);
                    Console.WriteLine($"V8_DOKAN_REFRESHED_LIST_AND_REOPEN_SHA {freshCount} {Convert.ToHexString(SHA256.HashData(sameSessionBytes))}");
                    await writing.StopAsync();
                }
                original = next;
            }
            if (sequential)
            {
                // Real authenticated private sequential route, genuine managed
                // Dokan callbacks only. Never load/install the native driver.
                var target = Assert.IsType<V8PinnedReadScope>(seededTarget);
                byte[] next = Enumerable.Range(0, 5 * 1024 * 1024 + 19).Select(i => (byte)(i * 31 + 17)).ToArray();
                string mountedPath = "\\" + name;
                await using (var writing = BuildHttps(writes: true, sequentialTarget: target))
                {
                    await writing.StartAsync();
                    using var client = await LoginOwnerAsync(writing);
                    var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                    var mode = DokanFileAccess.WriteData;
                    using (var abandoned = await V8DokanReadOnlyFileSystem.OpenPrivateSequentialWriteFixtureAsync(
                        client, scope, vol, enrollment.Card, volumePass, _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token))
                    {
                        var edit = new CallbackInfo();
                        Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, mode, FileShare.None,
                            FileMode.Open, FileOptions.None, FileAttributes.Normal, edit));
                        Assert.Equal(DokanResult.Success, abandoned.SetEndOfFile(mountedPath, next.Length, edit));
                        Assert.Equal(DokanResult.Success, abandoned.WriteFile(mountedPath, next[..65536], out int written, 0, edit));
                        Assert.Equal(65536, written);
                        abandoned.Cleanup(mountedPath, edit);
                        abandoned.CloseFile(mountedPath, edit);
                        var previous = new CallbackInfo();
                        Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                            FileMode.Open, FileOptions.None, FileAttributes.Normal, previous));
                        var old = new byte[original.Length];
                        Assert.Equal(DokanResult.Success, abandoned.ReadFile(mountedPath, old, out int read, 0, previous));
                        Assert.Equal(original.Length, read);
                        Assert.Equal(SHA256.HashData(original), SHA256.HashData(old));
                        abandoned.CloseFile(mountedPath, previous);
                    }
                    using var commit = await V8DokanReadOnlyFileSystem.OpenPrivateSequentialWriteFixtureAsync(
                        client, scope, vol, enrollment.Card, volumePass, _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    Assert.Equal(DokanResult.AccessDenied, commit.CreateFile(mountedPath,
                        DokanFileAccess.ReadData | DokanFileAccess.WriteData, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                    var writer = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, writer));
                    Assert.Equal(DokanResult.Success, commit.SetEndOfFile(mountedPath, next.Length, writer));
                    for (int offset = 0; offset < next.Length;)
                    {
                        int n = Math.Min(65536, next.Length - offset);
                        Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, next.AsSpan(offset, n).ToArray(),
                            out int written, offset, writer));
                        Assert.Equal(n, written);
                        offset += n;
                    }
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.GetFileInformation(mountedPath, out var stat, new CallbackInfo()));
                    Assert.Equal(next.LongLength, stat.Length);
                    commit.Cleanup(mountedPath, writer);
                    var readHandle = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, readHandle));
                    byte[] observed = new byte[next.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, observed, out int total, 0, readHandle));
                    Assert.Equal(next.Length, total);
                    Assert.Equal(SHA256.HashData(next), SHA256.HashData(observed));
                    commit.CloseFile(mountedPath, readHandle);
                    await using var verify = writing.Services.CreateAsyncScope();
                    var db = verify.ServiceProvider.GetRequiredService<AppDbContext>();
                    Assert.Equal(2, await db.Set<V8SaveOperationReceipt>().CountAsync());
                    Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    Console.WriteLine($"V8_DOKAN_PRIVATE_SEQUENTIAL_MANAGED_SHA BYTES={total} SHA={Convert.ToHexString(SHA256.HashData(observed))} CLEANUP_UNPUBLISHED FLUSH_ONCE");
                    await writing.StopAsync();
                }
                original = next;
            }
            {
                await using var host = BuildHttps(writes: false);
                await host.StartAsync();
                using var client = await LoginOwnerAsync(host);
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                // Invoke the real managed adapter only. Do not construct Dokan(), mount a drive, or install a driver.
                using var fs = await V8DokanReadOnlyFileSystem.OpenAsync(client, scope, vol, enrollment.Card, volumePass, lifecycle.Token);
                string path = "\\" + name;
                var rootInfo = new CallbackInfo { IsDirectory = true };
                Assert.Equal(DokanResult.Success, fs.FindFiles("\\", out var files, rootInfo));
                Assert.Equal(name, Assert.Single(files).FileName);
                Assert.Equal(DokanResult.Success, fs.GetFileInformation(path, out var stat, new CallbackInfo()));
                Assert.Equal(original.LongLength, stat.Length);
                Assert.True(stat.Attributes.HasFlag(FileAttributes.ReadOnly));
                var denied = new CallbackInfo();
                Assert.Equal(DokanResult.AccessDenied, fs.CreateFile(path, DokanFileAccess.GenericWrite, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, denied));
                Assert.Equal(DokanResult.AccessDenied, fs.DeleteFile(path, denied));
                Assert.Equal(DokanResult.AccessDenied, fs.WriteFile(path, [1], out int written, 0, denied));
                Assert.Equal(0, written);

                var first = new CallbackInfo();
                var second = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, first));
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, second));
                Assert.Equal(DokanResult.SharingViolation, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                var whole = new byte[original.Length];
                Assert.Equal(DokanResult.Success, fs.ReadFile(path, whole, out int count, 0, first));
                Assert.Equal(original.Length, count);
                byte[] observed = SHA256.HashData(whole);
                Assert.Equal(SHA256.HashData(original), observed);
                fs.Cleanup(path, first);
                fs.CloseFile(path, first);
                byte[] tail = new byte[19];
                Assert.Equal(DokanResult.Success, fs.ReadFile(path, tail, out count, original.Length - tail.Length, second));
                Assert.Equal(tail.Length, count);
                Assert.Equal(original[^tail.Length..], tail);
                lifecycle.Cancel();
                Assert.Equal(DokanResult.AccessDenied, fs.ReadFile(path, tail, out count, 0, second));
                Assert.Equal(0, count);
                Assert.All(tail, b => Assert.Equal((byte)0, b));
                fs.Cleanup(path, second);
                Console.WriteLine($"V8_DOKAN_MANAGED_CALLBACK_SHA writes={write} {Convert.ToHexString(observed)}");
                await host.StopAsync();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(volumePass);
            root.Delete(recursive: true);
        }

        async Task VerifyMobileNamespaceAsync()
        {
            await using var writing = BuildHttps(writes: true, normalWriter: true);
            await writing.StartAsync(lifecycle.Token);
            var origin = new UriBuilder(new Uri(Assert.Single(writing.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses))) { Host = "localhost" }.Uri;
            using var auth = new HttpClient(PinFixture()) { BaseAddress = origin };
            using var logged = await auth.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, pw));
            logged.EnsureSuccessStatusCode();
            var reply = Assert.IsType<LoginResponse>(await logged.Content.ReadFromJsonAsync<LoginResponse>());
            var keys = new MemorySecureKeyStore();
            using var mobile = new AppServices(keys, new MemoryAppSettings(), new RecordingFileViewer());
            mobile.Session.ConfigureServer(origin.AbsoluteUri);
            mobile.Session.SetToken(reply.AccessToken);
            using var vm = new V8OwnerVolumesViewModel(mobile, () => new V8EnrollmentSession(mobile.Session, origin,
                mobile.Session.AuthenticationVersion, new CistaNasV8SigningIdentityClient(origin, reply.AccessToken, PinFixture())));
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            vm.PropertyChanged += (_, args) => { if (args.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult(); };
            mobile.Navigation.NavigateToRoot(vm);
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), lifecycle.Token);
            Assert.True(vm.IsNormalWriter, vm.Error);
            vm.Deployment = deployment.ToString("D"); vm.Fingerprint = enrollment.Card.Fingerprint;
            await vm.ConfirmPinCommand.ExecuteAsync(null);
            Assert.True(vm.IsBound, vm.Error);
            vm.SelectedId = volume;
            string folderPassword = Encoding.UTF8.GetString(volumePass), communication = Encoding.UTF8.GetString(phrase);
            await RefreshAsync();
            var source = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == name));
            Assert.Equal(seededTarget!.File, source.FileScope!.File);
            // Prepare and confirm are distinct; cancel and refresh the signed list
            // before preparing the same destination again.
            await DirectoryAsync("docs"); await DirectoryAsync("docs/work");
            await MoveAsync(name, "docs/work/rename.bin");
            await MoveAsync("docs", "Archive");
            var moved = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == "Archive/work/rename.bin"));
            Assert.Equal(source.FileScope, moved.FileScope);
            using var independent = await LoginOwnerAsync(writing, normalWriter: true);
            var bound = independent.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await independent.GetOwnAsync()), deployment, ownerPin);
            var state = Assert.IsType<V8OwnOwnerVolume>(await independent.ReadOwnOwnerVolumeAsync(bound, volume));
            using var unlocked = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
            byte[] group = unlocked.Borrow().ToArray();
            try
            {
                var list = Assert.IsType<V8VerifiedNamespace>(await independent.ListVerifiedOwnerNamespaceAsync(bound, enrollment.Card, volume, 1, group, lifecycle.Token));
                var item = Assert.Single(list.Entries.Where(e => e.RelativePath == moved.Path));
                using var reader = await independent.OpenVerifiedOwnerPinnedFileAsync(bound, moved.FileScope!, item.VerifiedMetadata!, group, lifecycle.Token);
                byte[] read = new byte[original.Length];
                int offset = 0;
                while (offset < read.Length)
                { int got = await reader.ReadAsync(offset, read.AsMemory(offset, Math.Min(V8PinnedFileReader.MaxReadBytes, read.Length - offset))); Assert.True(got > 0); offset += got; }
                Assert.Equal(SHA256.HashData(original), SHA256.HashData(read));
                Console.WriteLine($"V8_MOBILE_NAMESPACE_MOVED_SUBTREE_SHA {Convert.ToHexString(SHA256.HashData(read))} BYTES={read.Length}");
            }
            finally { CryptographicOperations.ZeroMemory(group); }
            vm.SelectedNamespaceEntry = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == "Archive"));
            Passwords(); await vm.PrepareRemoveCommand.ExecuteAsync(null);
            Assert.False(vm.HasNamespaceDraft); // Nonempty subtree may not be recursively removed.
            Assert.StartsWith("操作を準備できません", vm.FileStatus);
            Assert.Empty(vm.FilePassword); Assert.Empty(vm.FileSigningPassword);
            Assert.Contains(vm.NamespaceEntries, e => e.Path == moved.Path);
            await MoveAsync(moved.Path, "Archive/work/Rename.bin");
            await RemoveAsync("Archive/work/Rename.bin");
            await RemoveAsync("Archive/work"); await RemoveAsync("Archive");
            Assert.Empty(vm.NamespaceEntries);
            byte[] finalGroup = unlocked.Borrow().ToArray();
            try
            {
                var final = Assert.IsType<V8VerifiedNamespace>(await independent.ListVerifiedOwnerNamespaceAsync(bound,
                    enrollment.Card, volume, 1, finalGroup, lifecycle.Token));
                Assert.Empty(final.Entries);
            }
            finally { CryptographicOperations.ZeroMemory(finalGroup); }
            Assert.Empty(keys.Keys);
            mobile.ClearSession();
            Assert.False(vm.HasNamespaceDraft);
            Console.WriteLine("V8_MOBILE_NAMESPACE_CREATE_NESTED_MOVE_RENAME_CASE_UNLINK_EMPTY_DIR_LOGOUT");
            await writing.StopAsync(lifecycle.Token);

            void Passwords() { vm.FilePassword = folderPassword; vm.FileSigningPassword = communication; }
            async Task RefreshAsync()
            {
                vm.FilePassword = folderPassword;
                await vm.ListExistingFilesCommand.ExecuteAsync(null);
            }
            async Task ConfirmAsync()
            {
                Assert.True(vm.HasNamespaceDraft, vm.FileStatus);
                Assert.Empty(vm.FilePassword); Assert.Empty(vm.FileSigningPassword);
                await vm.ConfirmNamespaceCommand.ExecuteAsync(null);
                Assert.False(vm.HasNamespaceDraft, vm.FileStatus);
                Assert.Contains("操作を確認しました", vm.FileStatus);
                await RefreshAsync();
            }
            async Task DirectoryAsync(string path)
            {
                vm.NamespaceDestination = path; Passwords(); await vm.PrepareDirectoryCommand.ExecuteAsync(null);
                Assert.True(vm.CanCancelNamespace); Assert.DoesNotContain(vm.NamespaceEntries, e => e.Path == path);
                // Explicit cancel is allowed before any send; the same path can be prepared afresh.
                vm.CancelNamespaceCommand.Execute(null); Assert.False(vm.HasNamespaceDraft);
                await RefreshAsync(); Assert.DoesNotContain(vm.NamespaceEntries, e => e.Path == path);
                vm.NamespaceDestination = path; Passwords(); await vm.PrepareDirectoryCommand.ExecuteAsync(null);
                await ConfirmAsync(); Assert.Contains(vm.NamespaceEntries, e => e.Path == path && e.FileScope is null);
            }
            async Task MoveAsync(string from, string to)
            {
                vm.SelectedNamespaceEntry = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == from));
                vm.NamespaceDestination = to; Passwords(); await vm.PrepareMoveCommand.ExecuteAsync(null);
                await ConfirmAsync(); Assert.Contains(vm.NamespaceEntries, e => e.Path == to);
                Assert.DoesNotContain(vm.NamespaceEntries, e => e.Path == from);
            }
            async Task RemoveAsync(string path)
            {
                vm.SelectedNamespaceEntry = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == path));
                Passwords(); await vm.PrepareRemoveCommand.ExecuteAsync(null);
                await ConfirmAsync(); Assert.DoesNotContain(vm.NamespaceEntries, e => e.Path == path);
            }
        }

        async Task VerifyMobileFolderUploadAsync()
        {
            const string destination = "docs/work/dokan-ro-note.bin";
            long revision = 0;
            V8PinnedReadScope? current = null;
            byte[] final = [];
            await using (var writing = BuildHttps(writes: true, normalWriter: true))
            {
                await writing.StartAsync(lifecycle.Token);
                var origin = new UriBuilder(new Uri(Assert.Single(writing.Services.GetRequiredService<IServer>().Features
                    .Get<IServerAddressesFeature>()!.Addresses))) { Host = "localhost" }.Uri;
                using var auth = new HttpClient(PinFixture()) { BaseAddress = origin };
                using var logged = await auth.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, pw)); logged.EnsureSuccessStatusCode();
                var reply = Assert.IsType<LoginResponse>(await logged.Content.ReadFromJsonAsync<LoginResponse>());
                using var mobile = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
                mobile.Session.ConfigureServer(origin.AbsoluteUri); mobile.Session.SetToken(reply.AccessToken);
                using var vm = new V8OwnerVolumesViewModel(mobile, () => new V8EnrollmentSession(mobile.Session, origin,
                    mobile.Session.AuthenticationVersion, new CistaNasV8SigningIdentityClient(origin, reply.AccessToken, PinFixture())));
                var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                vm.PropertyChanged += (_, args) => { if (args.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult(); };
                mobile.Navigation.NavigateToRoot(vm); await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), lifecycle.Token);
                Assert.True(vm.IsNormalWriter, vm.Error);
                vm.Deployment = deployment.ToString("D"); vm.Fingerprint = enrollment.Card.Fingerprint;
                await vm.ConfirmPinCommand.ExecuteAsync(null); Assert.True(vm.IsBound, vm.Error); vm.SelectedId = volume;
                await RefreshAsync();
                foreach (string folder in new[] { "docs", "docs/work" })
                {
                    vm.NamespaceDestination = folder; Passwords(); await vm.PrepareDirectoryCommand.ExecuteAsync(null);
                    Assert.True(vm.HasNamespaceDraft, vm.FileStatus); await vm.ConfirmNamespaceCommand.ExecuteAsync(null);
                    Assert.Contains("操作を確認しました", vm.FileStatus); await RefreshAsync();
                }
                using var independent = await LoginOwnerAsync(writing, normalWriter: true);
                for (int generation = 1; generation <= 3; generation++)
                {
                    final = Enumerable.Range(0, (generation == 2 ? 7 : generation == 1 ? 6 : 5) * 1024 * 1024 + generation)
                        .Select(i => (byte)(i * 17 + generation)).ToArray();
                    var data = new MemoryStream(final, writable: false);
                    Task<V8OwnerVolumesViewModel.FileSource?> Pick(CancellationToken _) => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(data, final.Length, name));
                    Passwords();
                    if (generation == 1)
                    {
                        vm.SelectedNamespaceEntry = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == "docs/work"));
                        await vm.PrepareFileInFolderAsync(Pick);
                        Assert.Contains(destination, vm.FilePrepared);
                    }
                    else
                    {
                        vm.SelectedExistingFile = Assert.Single(vm.ExistingFiles.Where(e => e.Path == destination));
                        await vm.PrepareReplacementAsync(Pick);
                    }
                    Assert.True(vm.HasFileDraft, vm.FileStatus); Assert.Empty(vm.FilePassword); Assert.Empty(vm.FileSigningPassword);
                    await vm.SaveFileCommand.ExecuteAsync(null); Assert.False(vm.HasFileDraft, vm.FileStatus);
                    await RefreshAsync();
                    var observed = Assert.Single(vm.ExistingFiles.Where(e => e.Path == destination)).Scope;
                    Assert.Equal(generation, observed.ContentGeneration);
                    if (current is not null) Assert.Equal(current.File, observed.File);
                    current = observed;
                    revision = await VerifyAsync(independent, observed, final);
                    Console.WriteLine($"V8_MOBILE_NESTED_STREAM_G{generation}_SHA {Convert.ToHexString(SHA256.HashData(final))} BYTES={final.Length} ROOT_SAME_NAME_UNCHANGED");
                }
                // A sibling collision is rejected during preparation without reading or replacing input.
                vm.SelectedNamespaceEntry = Assert.Single(vm.NamespaceEntries.Where(e => e.Path == "docs/work"));
                Passwords(); using var duplicate = new MemoryStream(final, writable: false);
                await vm.PrepareFileInFolderAsync(_ => Task.FromResult<V8OwnerVolumesViewModel.FileSource?>(new(duplicate, final.Length, name)));
                Assert.False(vm.HasFileDraft); Assert.False(duplicate.CanRead);
                Assert.Equal(revision, await VerifyAsync(independent, current!, final));
                mobile.ClearSession(); await writing.StopAsync(lifecycle.Token);
                void Passwords() { vm.FilePassword = Encoding.UTF8.GetString(volumePass); vm.FileSigningPassword = Encoding.UTF8.GetString(phrase); }
                async Task RefreshAsync() { vm.FilePassword = Encoding.UTF8.GetString(volumePass); await vm.ListExistingFilesCommand.ExecuteAsync(null); }
            }
            string pair = Path.Combine(root.FullName, "independent-mobile-nested-upload-pair");
            await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"), pair,
                new V8ExpectedSnapshot(deployment, volume, 1, revision), ownerPin, lifecycle.Token);
            dbPath = Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            await using (var reopened = BuildHttps(writes: false))
            {
                await reopened.StartAsync(lifecycle.Token); using var independent = await LoginOwnerAsync(reopened);
                Assert.Equal(revision, await VerifyAsync(independent, current!, final));
                Console.WriteLine($"V8_MOBILE_NESTED_STREAM_INDEPENDENT_G3_SHA {Convert.ToHexString(SHA256.HashData(final))} BYTES={final.Length}");
                await reopened.StopAsync(lifecycle.Token);
            }
            async Task<long> VerifyAsync(CistaNasV8SigningIdentityClient client, V8PinnedReadScope expected, byte[] body)
            {
                var bound = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(bound, volume));
                using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
                byte[] group = unlocked.Borrow().ToArray();
                try
                {
                    var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(bound, enrollment.Card, volume, 1, group, lifecycle.Token));
                    var rootEntry = Assert.Single(list.Entries.Where(e => e.RelativePath == name));
                    var nested = Assert.Single(list.Entries.Where(e => e.RelativePath == destination));
                    Assert.Equal(seededTarget!.File, rootEntry.FileScope!.File); Assert.Equal(1, rootEntry.FileScope.ContentGeneration);
                    Assert.Equal(expected, nested.FileScope);
                    await CheckAsync(rootEntry, original); await CheckAsync(nested, body);
                    return list.CatalogRevision;
                    async Task CheckAsync(V8VerifiedNamespaceEntry entry, byte[] oracle)
                    {
                        using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(bound, entry.FileScope!, entry.VerifiedMetadata!, group, lifecycle.Token);
                        Assert.Equal(oracle.Length, reader.Length); using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        byte[] chunk = new byte[V8PinnedFileReader.MaxReadBytes];
                        for (long at = 0; at < reader.Length;)
                        {
                            int count = await reader.ReadAsync(at, chunk.AsMemory(0, (int)Math.Min(chunk.Length, reader.Length - at)));
                            Assert.True(count > 0); hash.AppendData(chunk, 0, count); at += count;
                        }
                        Assert.Equal(SHA256.HashData(oracle), hash.GetHashAndReset()); CryptographicOperations.ZeroMemory(chunk);
                    }
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
        }

        async Task VerifyAndroidNamespaceUiAsync(string directory)
        {
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)
                || Directory.EnumerateFileSystemEntries(directory).Any())
                throw new InvalidOperationException("Android namespace fixture directory must be fresh, absolute and isolated.");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifecycle.Token);
            deadline.CancelAfter(TimeSpan.FromMinutes(10));
            const string moved = "Archive/work/Renamed.bin";
            byte[] sha = SHA256.HashData(original);
            long revision = 0;
            V8VerifiedNamespaceEntry? removed = null;
            await using (var writing = BuildHttps(writes: true, normalWriter: true))
            {
                await writing.StartAsync(deadline.Token);
                var endpoint = new Uri(Assert.Single(writing.Services.GetRequiredService<IServer>().Features
                    .Get<IServerAddressesFeature>()!.Addresses));
                Assert.True(endpoint.IsLoopback);
                using var verifier = await LoginOwnerAsync(writing, normalWriter: true);
                var identity = Assert.IsType<V8OwnSigningIdentity>(await verifier.GetOwnAsync(deadline.Token));
                var bound = verifier.BindOwnerVolumes(identity, deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await verifier.ReadOwnOwnerVolumeAsync(bound, volume, deadline.Token));
                using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
                byte[] group = unlocked.Borrow().ToArray();
                try
                {
                    var before = Assert.IsType<V8VerifiedNamespace>(await verifier.ListVerifiedOwnerNamespaceAsync(bound,
                        enrollment.Card, volume, 1, group, lifecycle.Token, ct: deadline.Token));
                    removed = Assert.Single(before.Entries.Where(e => e.RelativePath == "qa-mobile-delete.bin"));
                    Assert.Equal(removedTarget, removed.FileScope);
                }
                finally { CryptographicOperations.ZeroMemory(group); }
                using var ca = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(root.FullName, "test-public-ca.pem"));
                var config = new
                {
                    Mode = "normal-owner-namespace",
                    Origin = new UriBuilder(endpoint) { Host = "localhost" }.Uri.GetLeftPart(UriPartial.Authority),
                    Certificate = Convert.ToBase64String(cert.RawData), RootCertificate = Convert.ToBase64String(ca.RawData),
                    CertificateSha256 = cert.GetCertHashString(HashAlgorithmName.SHA256), Deployment = deployment,
                    VolumeId = volume, OwnerAccount = owner, OwnerFingerprint = enrollment.Card.Fingerprint,
                    Username = owner, LoginPassword = pw, VolumePassword = Encoding.UTF8.GetString(volumePass),
                    CommunicationPassword = Encoding.UTF8.GetString(phrase), ExpectedSha = Convert.ToHexString(sha),
                    RecipientAccount = "", RecipientFingerprint = "", OwnerCard = "", SlotId = Guid.Empty,
                    VideoFileId = Guid.Empty, SlotPassword = "",
                };
                string ready = Path.Combine(directory, "android-ui-ready.json");
                await using (var output = new FileStream(ready + ".pending", FileMode.CreateNew, System.IO.FileAccess.Write, FileShare.None))
                    await JsonSerializer.SerializeAsync(output, config, cancellationToken: deadline.Token);
                File.Move(ready + ".pending", ready);
                Console.WriteLine("ANDROID_OWNER_NAMESPACE_FIXTURE_READY LOOPBACK_HTTPS TWO_SYNTHETIC_FILES");
                while (!File.Exists(Path.Combine(directory, "android-ui-done"))) await Task.Delay(250, deadline.Token);
                revision = await VerifyFinalAsync(verifier, removed);
                Console.WriteLine($"ANDROID_OWNER_NAMESPACE_HOST_SHA {Convert.ToHexString(sha)} BYTES={original.Length} REMOVED_SCOPE_DENIED");
                await writing.StopAsync(deadline.Token);
            }
            string pair = Path.Combine(root.FullName, "independent-android-namespace-pair");
            await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"), pair,
                new V8ExpectedSnapshot(deployment, volume, 1, revision), ownerPin, deadline.Token);
            dbPath = Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            await using (var reopened = BuildHttps(writes: false))
            {
                await reopened.StartAsync(deadline.Token);
                using var verifier = await LoginOwnerAsync(reopened);
                Assert.Equal(revision, await VerifyFinalAsync(verifier, removed!));
                Console.WriteLine($"ANDROID_OWNER_NAMESPACE_INDEPENDENT_RESTORE_SHA {Convert.ToHexString(sha)} BYTES={original.Length} REMOVED_SCOPE_DENIED");
                await reopened.StopAsync(deadline.Token);
            }
            async Task<long> VerifyFinalAsync(CistaNasV8SigningIdentityClient client, V8VerifiedNamespaceEntry deleted)
            {
                var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(deadline.Token));
                var bound = client.BindOwnerVolumes(identity, deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(bound, volume, deadline.Token));
                using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
                byte[] group = unlocked.Borrow().ToArray();
                try
                {
                    var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(bound,
                        enrollment.Card, volume, 1, group, lifecycle.Token, ct: deadline.Token));
                    Assert.Equal(new[] { "Archive", "Archive/work", moved }, list.Entries.Select(e => e.RelativePath).Order(StringComparer.Ordinal));
                    var entry = Assert.Single(list.Entries.Where(e => e.RelativePath == moved));
                    Assert.Equal(seededTarget!.File, entry.FileScope!.File); Assert.Equal(1, entry.FileScope.ContentGeneration);
                    using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(bound, entry.FileScope, entry.VerifiedMetadata!, group, deadline.Token);
                    Assert.Equal(original.Length, reader.Length);
                    byte[] read = new byte[original.Length];
                    for (int offset = 0; offset < read.Length;)
                    {
                        int count = await reader.ReadAsync(offset, read.AsMemory(offset, Math.Min(V8PinnedFileReader.MaxReadBytes, read.Length - offset)), deadline.Token);
                        Assert.True(count > 0); offset += count;
                    }
                    Assert.Equal(sha, SHA256.HashData(read));
                    var refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.OpenVerifiedOwnerPinnedFileAsync(bound,
                        deleted.FileScope!, deleted.VerifiedMetadata!, group, deadline.Token));
                    Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
                    return list.CatalogRevision;
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
        }

        async Task VerifyAndroidOwnerUiAsync(string directory)
        {
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)
                || Directory.EnumerateFileSystemEntries(directory).Any())
                throw new InvalidOperationException("Android owner UI fixture directory must be fresh, absolute and isolated.");
            string unique = Guid.NewGuid().ToString("N")[..12];
            string[] files = Enumerable.Range(1, 3).Select(g => $"qa-v8-android-owner-g{g}-{unique}.bin").ToArray();
            long[] sizes = [6L * 1024 * 1024 + 19, 7L * 1024 * 1024 + 38, 5L * 1024 * 1024 + 57];
            byte[][] shas = new byte[3][];
            for (int index = 0; index < files.Length; index++)
            {
                int generation = index + 1;
                byte[] oracle = Enumerable.Range(0, checked((int)sizes[index]))
                    .Select(i => (byte)(i * (29 + generation * 2) + generation)).ToArray();
                shas[index] = SHA256.HashData(oracle);
                await using var output = new FileStream(Path.Combine(directory, files[index]), FileMode.CreateNew, System.IO.FileAccess.Write, FileShare.None);
                await output.WriteAsync(oracle, lifecycle.Token);
            }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifecycle.Token);
            deadline.CancelAfter(TimeSpan.FromMinutes(10));
            V8PinnedReadScope? current = null;
            long revision = 0;
            await using (var writing = BuildHttps(writes: true, normalWriter: true))
            {
                await writing.StartAsync(deadline.Token);
                var endpoint = new Uri(Assert.Single(writing.Services.GetRequiredService<IServer>().Features
                    .Get<IServerAddressesFeature>()!.Addresses));
                Assert.True(endpoint.IsLoopback);
                using var ca = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(root.FullName, "test-public-ca.pem"));
                var config = new
                {
                    Mode = androidNestedUpload ? "normal-owner-nested-stream" : "normal-owner-stream",
                    Origin = new UriBuilder(endpoint) { Host = "localhost" }.Uri.GetLeftPart(UriPartial.Authority),
                    Certificate = Convert.ToBase64String(cert.RawData),
                    RootCertificate = Convert.ToBase64String(ca.RawData),
                    CertificateSha256 = cert.GetCertHashString(HashAlgorithmName.SHA256),
                    Deployment = deployment, VolumeId = volume, OwnerAccount = owner, OwnerFingerprint = enrollment.Card.Fingerprint,
                    Username = owner, LoginPassword = pw, VolumePassword = Encoding.UTF8.GetString(volumePass),
                    CommunicationPassword = Encoding.UTF8.GetString(phrase), OwnerFiles = files, OwnerLengths = sizes,
                    ExpectedSha = Convert.ToHexString(shas[2]),
                    RecipientAccount = "", RecipientFingerprint = "", OwnerCard = "", SlotId = Guid.Empty,
                    VideoFileId = Guid.Empty, SlotPassword = "",
                };
                string ready = Path.Combine(directory, "android-ui-ready.json");
                await using (var output = new FileStream(ready + ".pending", FileMode.CreateNew, System.IO.FileAccess.Write, FileShare.None))
                    await JsonSerializer.SerializeAsync(output, config, cancellationToken: deadline.Token);
                File.Move(ready + ".pending", ready);
                Console.WriteLine("ANDROID_OWNER_UI_FIXTURE_READY LOOPBACK_HTTPS DOCUMENTS_UI THREE_GENERATIONS");
                using var verifier = await LoginOwnerAsync(writing, normalWriter: true);
                Assert.True((await verifier.GetOwnAsync()) is not null && verifier.IsVerifiedNormalWriterSession);
                for (int index = 0; index < files.Length; index++)
                {
                    int generation = index + 1;
                    // The operator observes the actual app saved marker, then
                    // signals. The marker is not evidence: read every byte
                    // with a separately authenticated pinned owner session.
                    await WaitForMarkerAsync($"android-owner-g{generation}-done");
                    var observed = await ReadGenerationAsync(verifier, generation, shas[index], sizes[index]);
                    if (current is not null) Assert.Equal(current.File, observed.Scope.File);
                    current = observed.Scope; revision = observed.Revision;
                    Console.WriteLine($"ANDROID_OWNER_HOST_VERIFIED_G{generation} BYTES={sizes[index]} SHA={Convert.ToHexString(shas[index])}");
                    await File.WriteAllTextAsync(Path.Combine(directory, $"android-owner-g{generation}-verified"), "verified", deadline.Token);
                }
                await WaitForMarkerAsync("android-ui-done");
                await writing.StopAsync(deadline.Token);
            }
            // The host is stopped; independently copy the exact signed pair,
            // then read from the new database/object root with a new login.
            string pair = Path.Combine(root.FullName, "independent-android-owner-pair");
            await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"), pair,
                new V8ExpectedSnapshot(deployment, volume, 1, revision), ownerPin, deadline.Token);
            dbPath = Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            await using (var reopened = BuildHttps(writes: false))
            {
                await reopened.StartAsync(deadline.Token);
                using var verifier = await LoginOwnerAsync(reopened);
                var result = await ReadGenerationAsync(verifier, 3, shas[2], sizes[2]);
                Assert.Equal(current, result.Scope);
                Assert.Equal(revision, result.Revision);
                Console.WriteLine($"ANDROID_OWNER_INDEPENDENT_RESTORE_G3 BYTES={sizes[2]} SHA={Convert.ToHexString(shas[2])}");
                await reopened.StopAsync(deadline.Token);
            }

            async Task WaitForMarkerAsync(string marker)
            {
                while (!File.Exists(Path.Combine(directory, marker))) await Task.Delay(250, deadline.Token);
            }
            async Task<(V8PinnedReadScope Scope, long Revision)> ReadGenerationAsync(CistaNasV8SigningIdentityClient client,
                int generation, byte[] sha, long size)
            {
                var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(deadline.Token));
                var bound = client.BindOwnerVolumes(identity, deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(bound, volume, deadline.Token));
                using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
                byte[] group = unlocked.Borrow().ToArray();
                try
                {
                    var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(bound,
                        enrollment.Card, volume, 1, group, lifecycle.Token, ct: deadline.Token));
                    string expectedPath = androidNestedUpload ? "docs/work/" + files[0] : files[0];
                    var entry = Assert.Single(list.Entries.Where(e => e.RelativePath == expectedPath));
                    if (androidNestedUpload)
                    {
                        Assert.DoesNotContain(list.Entries, e => e.RelativePath == files[0]);
                        Assert.Contains(list.Entries, e => e.RelativePath == "docs/work" && e.FileScope is null);
                        Assert.Contains(list.Entries, e => e.RelativePath == "docs" && e.FileScope is null);
                    }
                    var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                    Assert.Equal(generation, scope.ContentGeneration);
                    using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(bound, scope, entry.VerifiedMetadata!, group, deadline.Token);
                    Assert.Equal(size, reader.Length);
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] buffer = new byte[V8PinnedFileReader.MaxReadBytes];
                    try
                    {
                        for (long at = 0; at < reader.Length;)
                        {
                            int wanted = (int)Math.Min(buffer.Length, reader.Length - at);
                            int count = await reader.ReadAsync(at, buffer.AsMemory(0, wanted), deadline.Token);
                            Assert.Equal(wanted, count);
                            hash.AppendData(buffer, 0, count);
                            at += count;
                        }
                        Assert.Equal(sha, hash.GetHashAndReset());
                    }
                    finally { CryptographicOperations.ZeroMemory(buffer); }
                    return (scope, list.CatalogRevision);
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
        }

        async Task VerifyNormalWritableAsync()
        {
            const string directory = @"\Documents";
            const string nested = @"\Documents\Work";
            const string path = @"\Documents\Work\large.bin";
            const string renamed = @"\Documents\Work\Renamed.bin";
            const string temp = @"\Documents\Work\temp.bin";
            byte[] expected = new byte[5 * 1024 * 1024 + 19];
            byte[] body = Enumerable.Range(0, 3 * 1024 * 1024 + 7).Select(i => (byte)(i * 71 + 9)).ToArray();
            body.CopyTo(expected, 1024 * 1024 - 3);
            await using (var writing = BuildHttps(writes: true, normalWriter: true))
            {
                await writing.StartAsync();
                using var client = await LoginOwnerAsync(writing, normalWriter: true);
                var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
                Assert.True(client.IsVerifiedNormalWriterSession);
                Assert.False(client.IsNumericLoopbackSession);
                var scope = client.BindOwnerVolumes(identity, deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                if (nativeGui)
                    expected = await UseGuiAsync(client, identity, expected, body, mainGui ? new UriBuilder(new Uri(Assert.Single(writing.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses))) { Host = "localhost" }.Uri : null);
                else
                {
                var projection = await V8DokanProjectionSession.OpenAsync(client, identity, scope, vol,
                    enrollment.Card, volumePass, phrase, lifecycle.Token, lifecycle.Token);
                using var fs = new V8DokanWritableFileSystem(projection);
                var cap = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(scope, volume, lifecycle.Token));
                Assert.Equal(4, cap.InitialRootLimit);
                Assert.Equal(4, cap.AvailableInitialRoots);
                Assert.Null(await client.ReadNormalWriterInitialCapacityAsync(scope, Guid.NewGuid(), lifecycle.Token));
                Assert.Equal(DokanResult.Success, fs.GetDiskFreeSpace(out long free, out long capacityTotal, out long totalFree, new CallbackInfo()));
                Assert.Equal(cap.TotalPlainBytes, capacityTotal);
                Assert.Equal(cap.AvailablePlainBytes, free);
                Assert.Equal(free, totalFree);
                if (nativeDokan)
                {
                    // Only a dedicated unused drive letter; never touch or unlock
                    // existing user volumes. The actual driver must already exist.
                    var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    string letter = Enumerable.Range('T', 'Z' - 'T' + 1).Reverse()
                        .Select(c => ((char)c).ToString()).First(c => !occupied.Contains(c));
                    string mount = letter + @":\";
                    using var dokan = new DokanNet.Dokan(logger: null!);
                    using var instance = new DokanInstanceBuilder(dokan).ConfigureOptions(o =>
                    {
                        o.MountPoint = mount;
                        o.Options = DokanOptions.FixedDrive;
                        o.TimeOut = TimeSpan.FromSeconds(60);
                        o.Version = DokanInstanceBuilder.DOKAN_VERSION;
                    }).Build(fs);
                    // Register before requesting unmount; registration after
                    // the driver closed the context can lose the close signal.
                    var detached = Task.Run(() => instance.WaitForFileSystemClosed(uint.MaxValue));
                    Console.WriteLine($"V8_DOKAN_NATIVE_FIXTURE_MOUNT {mount}");
                    try
                    {
                        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                        while (!Directory.Exists(mount)) await Task.Delay(100, wait.Token);
                        Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
                        string folderPath = Path.Combine(mount, @"Documents\Work");
                        Directory.CreateDirectory(folderPath);
                        string filePath = Path.Combine(folderPath, "large.bin");
                        using (var stream = new FileStream(filePath, FileMode.CreateNew, System.IO.FileAccess.ReadWrite, FileShare.None))
                        {
                            stream.SetLength(expected.Length);
                            stream.Position = 1024 * 1024 - 3;
                            stream.Write(body);
                            stream.Flush(flushToDisk: true);
                            byte[] patch = [0x65, 0x12, 0x29, 0x41];
                            patch.CopyTo(expected, 4 * 1024 * 1024 - 1);
                            stream.Position = 4 * 1024 * 1024 - 1;
                            stream.Write(patch);
                            stream.SetLength(expected.Length - 7);
                            stream.SetLength(expected.Length);
                            stream.Position = stream.Length;
                            byte[] append = [0x70, 0x33, 0x17];
                            stream.Write(append);
                            expected = [.. expected, .. append];
                        }
                        Assert.Equal(SHA256.HashData(expected), SHA256.HashData(File.ReadAllBytes(filePath)));
                        string destination = Path.Combine(folderPath, "Renamed.bin");
                        string temporaryPath = Path.Combine(folderPath, "temp.bin");
                        File.WriteAllBytes(temporaryPath, [0x31, 0x23]);
                        using (var pinnedRead = File.OpenRead(temporaryPath))
                        {
                            Assert.Equal(SHA256.HashData(new byte[] { 0x31, 0x23 }), SHA256.HashData(pinnedRead));
                            File.Move(filePath, destination);
                            pinnedRead.Position = 0;
                            Assert.Equal(SHA256.HashData(new byte[] { 0x31, 0x23 }), SHA256.HashData(pinnedRead));
                        }
                        string replacementPath = Path.Combine(folderPath, "replace-target.bin");
                        File.WriteAllBytes(replacementPath, [0x22]);
                        using (var pinnedRead = File.OpenRead(destination))
                        {
                            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(pinnedRead));
                            File.Move(temporaryPath, replacementPath, overwrite: true);
                            Assert.False(File.Exists(temporaryPath));
                            Assert.Equal(new byte[] { 0x31, 0x23 }, File.ReadAllBytes(replacementPath));
                            Console.WriteLine("V8_DOKAN_NORMAL_NATIVE_ATOMIC_REPLACE_VERIFIED");
                            File.Delete(replacementPath);
                            pinnedRead.Position = 0;
                            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(pinnedRead));
                        }
                        Console.WriteLine("V8_NAMESPACE_RISK_DOKAN_NATIVE_MOVE_REPLACE_UNLINK_UNRELATED_PINNED_READ");
                        Assert.False(File.Exists(replacementPath));
                        Assert.False(File.Exists(temporaryPath));
                        Assert.False(File.Exists(filePath));
                        Assert.Equal(SHA256.HashData(expected), SHA256.HashData(File.ReadAllBytes(destination)));
                        Assert.False(fs.HasCloseFailure);
                        Console.WriteLine($"V8_DOKAN_NORMAL_NATIVE_RANDOM_CREATE_APPEND_RENAME_DELETE_SHA BYTES={expected.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))}");
                    }
                    finally
                    {
                        Assert.True(dokan.RemoveMountPoint(mount), "Native unmount request failed.");
                        await fs.NativeDetached.WaitAsync(TimeSpan.FromSeconds(30));
                        uint waitResult = await detached.WaitAsync(TimeSpan.FromSeconds(30));
                        Assert.Equal(0u, waitResult);
                        using var gone = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                        while (Directory.Exists(mount)) await Task.Delay(100, gone.Token);
                        Console.WriteLine("V8_DOKAN_NORMAL_NATIVE_DETACHED");
                    }
                }
                else
                {
                var access = DokanFileAccess.GenericRead | DokanFileAccess.GenericWrite;
                foreach (string folder in new[] { directory, nested })
                {
                    var d = new CallbackInfo { IsDirectory = true };
                    Assert.Equal(DokanResult.Success, fs.CreateFile(folder, access, FileShare.None,
                        FileMode.CreateNew, FileOptions.None, FileAttributes.Directory, d));
                    fs.Cleanup(folder, d);
                }
                // Native Windows MoveDirectory opens the destination parent
                // using FILE_ADD_SUBDIRECTORY == AppendData. This is a
                // metadata directory handle and must not enter file append.
                var addSubdirectory = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(directory,
                    DokanFileAccess.AppendData | DokanFileAccess.Synchronize, FileShare.ReadWrite | FileShare.Delete,
                    FileMode.Open, FileOptions.None, FileAttributes.None, addSubdirectory));
                Assert.True(addSubdirectory.IsDirectory);
                fs.Cleanup(directory, addSubdirectory);
                Assert.False(fs.HasCloseFailure);
                Assert.Equal(DokanResult.AccessDenied, fs.CreateFile(directory, DokanFileAccess.AppendData,
                    FileShare.ReadWrite, FileMode.Append, FileOptions.None, FileAttributes.Directory, new CallbackInfo()));
                Console.WriteLine("V8_DOKAN_DIRECTORY_ADD_SUBDIRECTORY_OPEN_NOT_FILE_APPEND");

                var h = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, access, FileShare.None,
                    FileMode.CreateNew, FileOptions.None, FileAttributes.Normal, h));
                Assert.Equal(DokanResult.Success, fs.SetEndOfFile(path, expected.Length, h));
                Assert.Equal(DokanResult.Success, fs.WriteFile(path, body, out int n, 1024 * 1024 - 3, h));
                Assert.Equal(body.Length, n);
                Assert.Equal(DokanResult.Success, fs.FlushFileBuffers(path, h));
                Assert.Equal(NtStatus.DiskFull, fs.WriteFile(path, new byte[] { 1, 2, 3 },
                    out int rejected, long.MaxValue - 1, h));
                Assert.Equal(0, rejected);
                Assert.Equal(NtStatus.DiskFull, fs.SetEndOfFile(path, long.MaxValue, h));
                Assert.Equal(NtStatus.DiskFull, fs.SetAllocationSize(path, long.MaxValue, h));
                Assert.Equal(DokanResult.Success, fs.GetFileInformation(path, out var still, h));
                Assert.Equal(expected.LongLength, still.Length);
                Assert.Equal(DokanResult.Success, fs.FlushFileBuffers(path, h));
                Assert.False(fs.HasCloseFailure);
                Console.WriteLine("V8_DOKAN_ABSOLUTE_GEOMETRY_REJECTED_NO_POISON");
                byte[] changed = [0x65, 0x12, 0x29, 0x41];
                changed.CopyTo(expected, 4 * 1024 * 1024 - 1);
                Assert.Equal(DokanResult.Success, fs.WriteFile(path, changed, out n, 4 * 1024 * 1024 - 1, h));
                Assert.Equal(changed.Length, n);
                Assert.Equal(DokanResult.Success, fs.SetEndOfFile(path, expected.Length - 7, h));
                Assert.Equal(DokanResult.Success, fs.SetEndOfFile(path, expected.Length, h));
                var appended = new byte[] { 0x70, 0x33, 0x17 };
                Assert.Equal(DokanResult.Success, fs.WriteFile(path, appended, out n, -1, h));
                Assert.Equal(appended.Length, n);
                expected = [.. expected, .. appended];
                // Ordinary close (no extra explicit fsync) publishes the next verified generation.
                fs.Cleanup(path, h);
                fs.CloseFile(path, h);
                Assert.False(fs.HasCloseFailure);

                var read = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(path.ToUpperInvariant(), DokanFileAccess.GenericRead,
                    FileShare.Read, FileMode.Open, FileOptions.None, FileAttributes.Normal, read));
                Assert.Equal(DokanResult.SharingViolation, fs.CreateFile(path, access, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                var observed = new byte[expected.Length];
                Assert.Equal(DokanResult.Success, fs.ReadFile(path, observed, out int bytes, 0, read));
                Assert.Equal(expected.Length, bytes);
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(observed));
                fs.Cleanup(path, read);

                // A verified, unrelated read handle must not prohibit the
                // ordinary source move. The target/path conflict rules remain.
                var temporary = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(temp, access, FileShare.None,
                    FileMode.CreateNew, FileOptions.None, FileAttributes.Normal, temporary));
                Assert.Equal(DokanResult.Success, fs.WriteFile(temp, [0x31, 0x23], out n, 0, temporary));
                fs.Cleanup(temp, temporary);
                Assert.False(fs.HasCloseFailure);
                var tempRead = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(temp, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, tempRead));
                var move = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, DokanFileAccess.Delete, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, move));
                Assert.Equal(DokanResult.Success, fs.MoveFile(path, renamed, false, move));
                fs.Cleanup(renamed, move);
                byte[] tempBytes = new byte[2];
                Assert.Equal(DokanResult.Success, fs.ReadFile(temp, tempBytes, out int tempCount, 0, tempRead));
                Assert.Equal(2, tempCount); Assert.Equal(new byte[] { 0x31, 0x23 }, tempBytes);
                fs.Cleanup(temp, tempRead);
                Assert.Equal(DokanResult.FileNotFound, fs.GetFileInformation(path, out _, new CallbackInfo()));

                // A common editor's atomic temporary-file replacement must
                // keep the source bytes and retire the exact previous target.
                string replaceTarget = Path.Combine(nested, "replace-target.bin");
                var oldTarget = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(replaceTarget, access, FileShare.None,
                    FileMode.CreateNew, FileOptions.None, FileAttributes.Normal, oldTarget));
                Assert.Equal(DokanResult.Success, fs.WriteFile(replaceTarget, [0x22], out n, 0, oldTarget));
                fs.Cleanup(replaceTarget, oldTarget);
                Assert.False(fs.HasCloseFailure);
                var anchorRead = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(renamed, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, anchorRead));
                var replace = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(temp, DokanFileAccess.Delete, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, replace));
                Assert.Equal(DokanResult.Success, fs.MoveFile(temp, replaceTarget, true, replace));
                fs.Cleanup(replaceTarget, replace);
                Assert.Equal(DokanResult.FileNotFound, fs.GetFileInformation(temp, out _, new CallbackInfo()));
                var replaced = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(replaceTarget, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, replaced));
                byte[] replacementBytes = new byte[2];
                Assert.Equal(DokanResult.Success, fs.ReadFile(replaceTarget, replacementBytes, out int replacedCount, 0, replaced));
                Assert.Equal(2, replacedCount);
                Assert.Equal(new byte[] { 0x31, 0x23 }, replacementBytes);
                fs.Cleanup(replaceTarget, replaced);
                Console.WriteLine("V8_DOKAN_NORMAL_MANAGED_ATOMIC_REPLACE_VERIFIED");
                var remove = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(replaceTarget, DokanFileAccess.Delete, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, remove));
                Assert.Equal(DokanResult.Success, fs.DeleteFile(replaceTarget, remove));
                fs.Cleanup(replaceTarget, remove); // caller did not set DeletePending
                Assert.Equal(DokanResult.Success, fs.GetFileInformation(replaceTarget, out _, new CallbackInfo()));
                var confirmed = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(replaceTarget, DokanFileAccess.Delete, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, confirmed));
                Assert.Equal(DokanResult.Success, fs.DeleteFile(replaceTarget, confirmed));
                confirmed.DeletePending = true;
                fs.Cleanup(replaceTarget, confirmed);
                Assert.False(fs.HasCloseFailure);
                Assert.Equal(DokanResult.FileNotFound, fs.GetFileInformation(replaceTarget, out _, new CallbackInfo()));
                byte[] afterUnrelated = new byte[expected.Length];
                Assert.Equal(DokanResult.Success, fs.ReadFile(renamed, afterUnrelated, out int anchorCount, 0, anchorRead));
                Assert.Equal(expected.Length, anchorCount);
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(afterUnrelated));
                fs.Cleanup(renamed, anchorRead);
                Console.WriteLine("V8_NAMESPACE_RISK_DOKAN_MANAGED_MOVE_REPLACE_UNLINK_UNRELATED_PINNED_READ");
                var after = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(scope, volume, lifecycle.Token));
                Assert.Equal(1, after.AvailableInitialRoots); // replacement/unlink does not credit retained drafts
                Assert.Equal(DokanResult.Success, fs.GetDiskFreeSpace(out free, out capacityTotal, out totalFree, new CallbackInfo()));
                Assert.Equal(after.AvailablePlainBytes, free);
                Assert.Equal(after.TotalPlainBytes, capacityTotal);
                Assert.Equal(free, totalFree);
                Console.WriteLine($"V8_DOKAN_INITIAL_CAPACITY_RETAINED_NO_CREDIT TOTAL={capacityTotal} FREE={free}");
                Console.WriteLine($"V8_DOKAN_NORMAL_MANAGED_RANDOM_CREATE_APPEND_RENAME_DELETE_SHA BYTES={bytes} SHA={Convert.ToHexString(SHA256.HashData(observed))}");
                // A vanished handle without Cleanup must discard the unflushed
                // edit, latch a status for UI, and stop later writes. Restart
                // verification below must still return the confirmed bytes.
                var lost = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(renamed, access, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, lost));
                Assert.Equal(DokanResult.Success, fs.WriteFile(renamed, [0x7e], out int unsaved, 0, lost));
                Assert.Equal(1, unsaved);
                fs.CloseFile(renamed, lost);
                Assert.True(fs.HasCloseFailure);
                Assert.True(fs.CloseFailure.IsCompletedSuccessfully);
                Console.WriteLine("V8_DOKAN_CLOSE_FAILURE_SIGNAL_NO_PUBLISH");
                }
                fs.Dispose();
                }
                await writing.StopAsync();
            }

            // Restart the ordinary fixture without write endpoints, use the existing
            // signed read-only callback path, and verify every byte again.
            await using var reopened = BuildHttps(writes: false);
            await reopened.StartAsync();
            using var readerClient = await LoginOwnerAsync(reopened);
            var readerScope = readerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await readerClient.GetOwnAsync()), deployment, ownerPin);
            var readerVolume = Assert.IsType<V8OwnOwnerVolume>(await readerClient.ReadOwnOwnerVolumeAsync(readerScope, volume));
            using var readOnly = await V8DokanReadOnlyFileSystem.OpenAsync(readerClient, readerScope, readerVolume,
                enrollment.Card, volumePass, lifecycle.Token);
            var final = new CallbackInfo();
            Assert.Equal(DokanResult.Success, readOnly.CreateFile(renamed, DokanFileAccess.GenericRead,
                FileShare.Read, FileMode.Open, FileOptions.None, FileAttributes.Normal, final));
            var finalBytes = new byte[expected.Length];
            Assert.Equal(DokanResult.Success, readOnly.ReadFile(renamed, finalBytes, out int total, 0, final));
            Assert.Equal(expected.Length, total);
            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(finalBytes));
            readOnly.Cleanup(renamed, final);
            Console.WriteLine($"V8_DOKAN_NORMAL_{(nativeGui ? "GUI" : nativeDokan ? "NATIVE" : "MANAGED")}_RESTART_SHA BYTES={total} SHA={Convert.ToHexString(SHA256.HashData(finalBytes))}");
            await reopened.StopAsync();
        }

        async Task<byte[]> UseGuiAsync(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity identity,
            byte[] expected, byte[] body, Uri? ordinaryOrigin)
        {
            // Only an unused T-Z drive that the actual native service mounted.
            var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
            string letter = Enumerable.Range('T', 'Z' - 'T' + 1).Reverse()
                .Select(c => ((char)c).ToString()).First(c => !occupied.Contains(c));
            string mount = letter + @":\";
            using var uiDone = new CancellationTokenSource();
            using var guiLogin = CancellationTokenSource.CreateLinkedTokenSource(lifecycle.Token);
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ui = new Thread(() =>
            {
                try
                {
                    if (ordinaryOrigin is null)
                        AppBuilder.Configure<WriterFixtureApplication>().UsePlatformDetect().SetupWithoutStarting();
                    else
                        AppBuilder.Configure<CistaNAS.Client.App>().UsePlatformDetect().SetupWithoutStarting();
                    ready.TrySetResult();
                    Dispatcher.UIThread.MainLoop(uiDone.Token);
                }
                catch (Exception error) { ready.TrySetException(error); }
            }) { IsBackground = true };
            ui.SetApartmentState(ApartmentState.STA);
            ui.Start();
            V8OwnerVolumesWindow? window = null;
            MainWindow? main = null;
            MainViewModel? model = null;
            try
            {
                await ready.Task.WaitAsync(TimeSpan.FromSeconds(20), lifecycle.Token);
                if (ordinaryOrigin is null)
                {
                    window = await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var view = new V8OwnerVolumesWindow(new DesktopV8ReceiverSession(client, identity, guiLogin.Token));
                        view.Show();
                        return view;
                    });
                }
                else
                {
                    // Use the ordinary GUI's production login/session logic.
                    // Only trust the generated fixture's exact certificate,
                    // with hostname verification and no system trust changes.
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        model = new MainViewModel(uri => new HttpClient(PinFixture()) { BaseAddress = uri },
                            connectV8: (uri, token) => new CistaNasV8SigningIdentityClient(uri, token, PinFixture()));
                        main = new MainWindow { DataContext = model };
                        main.Show();
                        main.FindControl<TextBox>("MainServerUrl")!.Text = ordinaryOrigin.AbsoluteUri;
                        Invoke(main, "MainConnect");
                    });
                    await WaitUiAsync("main connect", () => model!.InitializeCommand.ExecutionTask?.IsCompletedSuccessfully == true
                        && model.HasUsers);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        main!.FindControl<TextBox>("MainUsername")!.Text = owner;
                        var password = main.FindControl<TextBox>("MainPassword")!;
                        Assert.Equal('*', password.PasswordChar);
                        password.Text = pw;
                        Invoke(main, "MainLogin");
                    });
                    await WaitUiAsync("main verified login", () => model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is { Client.IsVerifiedNormalWriterSession: true });
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        Assert.True(model!.IsV8LimitedControlPlane);
                        Assert.False(model.IsV8NormalReadOnly);
                        Assert.True(main!.FindControl<TextBlock>("MainV8VolumeHome")!.IsVisible);
                        Assert.False(main.FindControl<ListBox>("MainLegacyVolumes")!.IsVisible);
                        Invoke(main!, "MainV8OwnerVolumes");
                    });
                    await WaitUiAsync("ordinary owner dialog", () => (window = main!.OwnedWindows.OfType<V8OwnerVolumesWindow>().SingleOrDefault())?.IsVisible == true);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        Assert.Equal(main, window!.Owner);
                        Assert.NotEqual(IntPtr.Zero, window.TryGetPlatformHandle()!.Handle);
                    });
                    Console.WriteLine("V8_DOKAN_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS");
                }
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window!.FindControl<TextBox>("Deployment")!.Text = deployment.ToString("D");
                    window.FindControl<TextBox>("Fingerprint")!.Text = ownerPin.Fingerprint;
                    Click(window, "Verify");
                });
                await WaitUiAsync("volume list", () => window.FindControl<ListBox>("VolumeIds")!.ItemsSource?
                    .Cast<object>().Contains(volume) == true);
                async Task AttachAsync()
                {
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        window.FindControl<ListBox>("VolumeIds")!.SelectedItem = volume;
                        window.FindControl<TextBox>("DriveLetter")!.Text = letter + ":";
                        var password = window.FindControl<TextBox>("DriveVolumePassword")!;
                        var communication = window.FindControl<TextBox>("DriveCommunicationPassword")!;
                        Assert.True(communication.IsVisible);
                        Assert.Equal('*', password.PasswordChar);
                        Assert.Equal('*', communication.PasswordChar);
                        password.Text = Encoding.UTF8.GetString(volumePass);
                        communication.Text = Encoding.UTF8.GetString(phrase);
                        Assert.Equal("読み書きドライブを開く", window.FindControl<Button>("MountDrive")!.Content);
                        Click(window, "MountDrive");
                        Assert.True(string.IsNullOrEmpty(password.Text));
                        Assert.True(string.IsNullOrEmpty(communication.Text));
                    });
                    await WaitUiAsync("Dokan writable attach", () =>
                        window.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text?.StartsWith("読み書き:", StringComparison.Ordinal) == true);
                    Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
                }
                await AttachAsync();
                string folder = Path.Combine(mount, @"Documents\Work");
                Directory.CreateDirectory(folder);
                string file = Path.Combine(folder, "large.bin");
                using (var stream = new FileStream(file, FileMode.CreateNew, System.IO.FileAccess.ReadWrite, FileShare.None))
                {
                    stream.SetLength(expected.Length);
                    stream.Position = 1024 * 1024 - 3;
                    stream.Write(body);
                    stream.Flush(flushToDisk: true);
                    byte[] patch = [0x65, 0x12, 0x29, 0x41];
                    patch.CopyTo(expected, 4 * 1024 * 1024 - 1);
                    stream.Position = 4 * 1024 * 1024 - 1;
                    stream.Write(patch);
                    stream.SetLength(expected.Length - 7);
                    stream.SetLength(expected.Length);
                    stream.Position = stream.Length;
                    byte[] append = [0x70, 0x33, 0x17];
                    stream.Write(append);
                    expected = [.. expected, .. append];
                }
                string destination = Path.Combine(folder, "Renamed.bin");
                File.Move(file, destination);
                string temp = Path.Combine(folder, "temp.bin"), replace = Path.Combine(folder, "replacement.bin");
                File.WriteAllBytes(temp, [0x31, 0x23]);
                File.WriteAllBytes(replace, [0x22]);
                File.Move(temp, replace, overwrite: true);
                Assert.Equal(new byte[] { 0x31, 0x23 }, File.ReadAllBytes(replace));
                File.Delete(replace);
                Assert.False(File.Exists(temp));
                Assert.False(File.Exists(replace));
                using (var live = File.OpenRead(destination))
                {
                    Assert.Equal(SHA256.HashData(expected), await SHA256.HashDataAsync(live, lifecycle.Token));
                    // An active file must not be silently discarded by explicit
                    // GUI detach. Close it and retry the ordinary user action.
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountDrive"));
                    await WaitUiAsync("busy unmount refused", () =>
                        window.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text == "解除未確認");
                    Assert.True(Directory.Exists(mount));
                }
                await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountDrive"));
                await WaitUiAsync("explicit detach", () =>
                    window.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text == "解除処理を終了しました。");
                Assert.False(Directory.Exists(mount));
                Console.WriteLine("V8_DOKAN_GUI_EXPLICIT_DETACH");
                await AttachAsync();
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(File.ReadAllBytes(destination)));
                Assert.Equal(expected.Length, new FileInfo(destination).Length);
                Console.WriteLine($"V8_DOKAN_GUI_NATIVE_REMOUNT_SHA BYTES={expected.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))}");
                if (ordinaryOrigin is null)
                {
                    guiLogin.Cancel();
                    await WaitUiAsync("logout closes owner window", () => !window.IsVisible);
                }
                else
                {
                    // Close the real owned modal, wait for the native detach,
                    // and click the actual logout button on the main screen.
                    await Dispatcher.UIThread.InvokeAsync(() => window.Close());
                    await WaitUiAsync("owner dialog closes", () => !window.IsVisible);
                    using (var closedDrive = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
                        while (Directory.Exists(mount)) await Task.Delay(100, closedDrive.Token);
                    await Dispatcher.UIThread.InvokeAsync(() => Invoke(main!, "MainLogout"));
                    await WaitUiAsync("main logout", () => !model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_DOKAN_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH");
                }
                using (var gone = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
                    while (Directory.Exists(mount)) await Task.Delay(100, gone.Token);
                Console.WriteLine("V8_DOKAN_GUI_NATIVE_LOGOUT_DETACH");
                return expected;
            }
            finally
            {
                try
                {
                    guiLogin.Cancel();
                    if (model is not null) await Dispatcher.UIThread.InvokeAsync(model.EndV8ReceiverSession);
                    if (window is not null)
                        await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                    if (main is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (main.IsVisible) main.Close(); });
                    // Verify the exact test drive was removed; do not manually
                    // unmount any other volume or recursively delete a mount.
                    using var gone = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    while (Directory.Exists(mount)) await Task.Delay(100, gone.Token);
                }
                finally { uiDone.Cancel(); }
            }

            async Task WaitUiAsync(string step, Func<bool> predicate)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifecycle.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(60));
                try
                {
                    while (!await Dispatcher.UIThread.InvokeAsync(predicate)) await Task.Delay(25, timeout.Token);
                }
                catch (OperationCanceledException) when (!lifecycle.IsCancellationRequested)
                {
                    var status = await Dispatcher.UIThread.InvokeAsync(() => window?.FindControl<TextBlock>("Status")?.Text);
                    throw new TimeoutException($"Windows GUI {step}: {status}");
                }
            }
            static void Invoke(Window view, string name)
            {
                var button = view.FindControl<Button>(name)!;
                Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible);
                new ButtonAutomationPeer(button).Invoke();
            }
            static void Click(Window view, string name)
            {
                var button = view.FindControl<Button>(name)!;
                Assert.True(button.IsEffectivelyEnabled);
                button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            }
        }

        async Task<CistaNasV8SigningIdentityClient> LoginOwnerAsync(WebApplication host, bool normalWriter = false)
        {
            var endpoint = new Uri(Assert.Single(host.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses));
            if (normalWriter) endpoint = new UriBuilder(endpoint) { Host = "localhost" }.Uri;
            using var http = new HttpClient(PinFixture()) { BaseAddress = endpoint };
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, pw));
            response.EnsureSuccessStatusCode();
            var reply = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
            return new CistaNasV8SigningIdentityClient(endpoint, reply.AccessToken, PinFixture());
        }

        HttpClientHandler PinFixture() => new()
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && CryptographicOperations.FixedTimeEquals(peer.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256))
        };
        WebApplication BuildHttps(bool writes, bool createNamed = false, V8PinnedReadScope? sequentialTarget = null, bool normalWriter = false)
        {
            const string issuer = "sequential-commit-fixture";
            const string audience = "sequential-commit-loopback-client";
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
            builder.Configuration["AllowedHosts"] = normalWriter ? "localhost" : "127.0.0.1";
            builder.WebHost.ConfigureKestrel(o =>
            {
                o.Limits.MaxRequestBodySize = 2L * 1024 * 1024;
                o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert!));
            });
            string path = dbPath;
            var options = new CistaNasOptions
            {
                DataRoot = root.FullName,
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
            };
            options.V8.DeploymentId = deployment;
            options.Jwt.Issuer = issuer;
            options.Jwt.Audience = audience;
            options.Jwt.AccessTokenMinutes = normalWriter ? 20 : 5;
            options.V8.EnrollmentEnabled = true;
            options.V8.ReceiverSlotManagementEnabled = true;
            builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
            builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
            builder.Services.AddCistaNasServices(options);
            builder.Services.AddScoped<V8VolumeBootstrap>();
            builder.Services.AddScoped<V8SigningIdentityRegistry>();
            builder.Services.AddScoped<V8VolumeSlotRegistry>();
            builder.Services.AddScoped<V8SignedAttachmentService>();
            builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
                new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
                sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
            {
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(jwtKey),
                    ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                    ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
                };
            });
            builder.Services.AddAuthorization();
            builder.Services.AddRateLimiter(o =>
            {
                o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
                o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
                o.AddPolicy("v8-transfer", _ => RateLimitPartition.GetNoLimiter("isolated-fixture-transfer"));
            });
            var app = builder.Build();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRateLimiter();
            app.MapCistaNasApi(app.MapGroup("/api/v1"));
            var drain = new V8SequentialWriterDrain();
            app.MapV8SigningIdentity(deployment, readOnly: normalWriter, writerDrain: drain, normalResolvedWriter: normalWriter);
            app.MapV8OwnerVolumes(deployment, readOnly: normalWriter, writerDrain: drain, normalResolvedWriter: normalWriter);
            app.MapV8ReceiverSlots(deployment, readOnly: normalWriter);
            app.MapV8NamespaceReads(deployment, storage);
            app.MapV8PinnedFileReads(deployment, storage);
            if (createNamed) app.MapV8NamedAdmittedFileWrites(deployment, storage);
            if (writes) app.MapV8SignedAdmittedFileWrites(deployment, storage);
            if (sequentialTarget is not null)
                app.MapPrivateNamedSequentialReplacement(sequentialTarget, ownerPin,
                    () => new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                        .UseSqlite($"Data Source={dbPath};Pooling=False",
                            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options),
                    storage, explicitlyEnabled: true);
            if (normalWriter)
            {
                AppDbContext Open() => new(new DbContextOptionsBuilder<AppDbContext>()
                    .UseSqlite($"Data Source={dbPath};Pooling=False",
                        sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);
                app.MapV8NamedAdmittedFileWrites(deployment, storage, drain);
                app.MapV8NamedChildAdmittedFileWrites(deployment, storage, drain);
                app.MapV8NamedDeeperAdmittedFileWrites(deployment, storage, drain);
                app.MapV8NamedNestedAdmittedFileWrites(deployment, storage, drain);
                app.MapV8NamespaceDirectories(deployment, drain);
                app.MapV8NamespaceChildDirectories(deployment, drain);
                app.MapV8NamespaceNestedDirectories(deployment, drain);
                app.MapV8NamespaceRenames(deployment, drain);
                app.MapV8NamespaceUnlinks(deployment, drain);
                app.MapV8NamespaceFileMoves(deployment, drain);
                app.MapV8NamespaceFileUnlinks(deployment, drain);
                app.MapV8NamespaceFileReplacements(deployment, drain);
                app.MapV8DirectoryMutations(deployment, drain);
                app.MapNormalWriterInitialCapacity(deployment, Open, storage, drain, normalTransport: true);
                app.MapNormalResolvedSequentialStreams(deployment, Open, storage, explicitlyEnabled: true, writerDrain: drain,
                    writeLimits: V8NormalLocalWriteServing.SequentialLimits, initialOverlayLimits: V8NormalLocalWriteServing.InitialOverlayLimits);
                app.MapNormalResolvedDifferentialReplacement(deployment, Open, storage, explicitlyEnabled: true, writerDrain: drain);
            }
            return app;
        }


    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenExistingReadWrite([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FlushExistingHandle(SafeFileHandle handle);


    private sealed class CallbackInfo : IDokanFileInfo
    {
        public object? Context { get; set; }
        public bool DeletePending { get; set; }
        public bool IsDirectory { get; set; }
        public bool NoCache => false;
        public bool PagingIo => false;
        public int ProcessId => Environment.ProcessId;
        public bool SynchronousIo => true;
        public bool WriteToEndOfFile => false;
        public bool TryResetTimeout(int milliseconds) => true;
        public System.Security.Principal.WindowsIdentity GetRequestor() => throw new NotSupportedException("The managed fixture does not access a native request token.");
    }

    private static X509Certificate2 CreateServerCertificate(string caPem)
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=CistaNAS isolated fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddMinutes(-2), now.AddMinutes(30));
        File.WriteAllText(caPem, ca.ExportCertificatePem());
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var leaf = request.Create(ca, now.AddMinutes(-1), now.AddMinutes(20), RandomNumberGenerator.GetBytes(16));
        using var linked = leaf.CopyWithPrivateKey(key);
        byte[] pfx = linked.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.DefaultKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }
}
