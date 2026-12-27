using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.RateLimiting;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.Views;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Api;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace CistaNAS.V8Desktop.SmokeTests;

public sealed class OwnerSmokeApp : Application
{
    private static bool _actualPicker;
    [STAThread]
    public static int Main(string[] args)
    {
        _actualPicker = args is ["--actual-picker"];
        if (args.Length != 0 && !_actualPicker) return 2;
        return AppBuilder.Configure<OwnerSmokeApp>().UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }
    public override void Initialize() => Styles.Add(new FluentTheme());
    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var owner = new Window { Title = "CistaNAS normal V8 desktop smoke", Width = 450, Height = 200 };
        desktop.MainWindow = owner;
        owner.Opened += async (_, _) =>
        {
            int result = 1;
            try { await VerifyAsync(owner); result = 0; }
            catch (Exception ex) { Console.Error.WriteLine(ex); }
            finally { owner.Close(); desktop.Shutdown(result); }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private static void Require(bool condition, string message)
    { if (!condition) throw new InvalidDataException(message); }
    private static async Task VerifyAsync(Window ownerWindow)
    {
        const string owner = "v8-native-desktop-synthetic-owner", name = "desktop.bin", pw = "Synthetic-desktop-Fixture-18!";
        using var lifecycle = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        var ct = lifecycle.Token;
        var root = Directory.CreateTempSubdirectory("qa-v8-desktop-normal-");
        string dbPath = Path.Combine(root.FullName, "catalog.sqlite");
        using var cert = CreateServerCertificate(Path.Combine(root.FullName, "test-public-ca.pem"));
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic owner phrase"u8.ToArray(),
            volumePass = "synthetic separately entered volume password"u8.ToArray();
        byte[] original = Enumerable.Range(0, 2 * 65536 + 19).Select(i => (byte)(i * 37 + 23)).ToArray();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var ownerPin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        V8PinnedReadScope? seedScope = null, removedScope = null, nestedScope = null;
        V8VerifiedNamespaceEntry? deletedEntry = null;
        V8PinnedReadScope? macScope = null;
        const string macPath = "Archive/work/mac-managed.bin";
        byte[]? macOracle = null;
        long revision = 0;
        byte[][] bodies = Enumerable.Range(1, 3).Select(g => Enumerable.Range(0,
            (g == 2 ? 7 : g == 1 ? 6 : 5) * 1024 * 1024 + g).Select(i => (byte)(i * 17 + g)).ToArray()).ToArray();
        string[] paths = bodies.Select((b, i) => Path.Combine(root.CreateSubdirectory($"source-{i}").FullName, name)).ToArray();
        try
        {
            // Test-only storage preflight, isolated from all signed application objects.
            // The endpoint intentionally maps provider IO failure to 503; retain only
            // the exception type/code and path length here, never provider paths or secrets.
            string probeKey = V8StagedObjectManifest.ObjectKey(new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1), Guid.NewGuid(), 0);
            // The temporary root is much shorter on Linux than on Windows/macOS.
            // Derive the padding from the actual path so every platform tests the
            // intended >260-character destination, rather than relaxing the assertion.
            int padding = Math.Max(1, 300 - Path.Combine(root.FullName, "probe00", probeKey).Length);
            string probeRoot = Path.Combine(root.FullName, "probe00", new string('p', padding));
            var probe = new LocalStorageProvider(probeRoot, enableImmutableCreate: true);
            int probePathLength = Path.Combine(probeRoot, probeKey).Length;
            try
            {
                using var bytes = new MemoryStream(new byte[] { 0x11, 0x22, 0x33 }, writable: false);
                Require(await probe.TryCreateImmutableAsync(probeKey, bytes, ct), "isolated storage preflight immutable create");
                Require(probePathLength > 260, "isolated long path preflight geometry");
                using var loser = new MemoryStream(new byte[] { 0xff }, writable: false);
                Require(!await probe.TryCreateImmutableAsync(probeKey, loser, ct), "isolated immutable collision");
                Require((await probe.ReadAsync(probeKey, ct))?.SequenceEqual(new byte[] { 0x11, 0x22, 0x33 }) == true, "isolated storage preflight readback");
                Require((await probe.ListAsync(null, ct)).SequenceEqual(new[] { probeKey }), "isolated immutable leftover");
                Console.WriteLine($"V8_DESKTOP_SMOKE_STORAGE_PREFLIGHT_OK PATH_LENGTH={probePathLength}");
            }
            catch (IOException ex)
            {
                Console.Error.WriteLine($"V8_DESKTOP_SMOKE_STORAGE_PREFLIGHT_FAIL PATH_LENGTH={probePathLength} HRESULT={ex.HResult:X8} NATIVE={(ex.InnerException as System.ComponentModel.Win32Exception)?.NativeErrorCode}");
                throw;
            }
            for (int i = 0; i < bodies.Length; i++) await File.WriteAllBytesAsync(paths[i], bodies[i], ct);
            await using (var setupHost = BuildHttps(writes: true, createNamed: true))
            {
                await using (var setup = setupHost.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync(ct);
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Require((await users.CreateAsync(new() { Id = owner, UserName = owner }, pw)).Succeeded, "synthetic account creation");
                    var registry = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Require(await registry.RegisterOwnAsync(deployment, owner, enrollment, ct) == V8EnrollmentResult.Created, "enrollment");
                }
                await setupHost.StartAsync(ct);
                using var client = await LoginOwnerAsync(setupHost);
                var identity = await client.GetOwnAsync(ct) ?? throw new InvalidDataException("own identity");
                var scope = client.BindOwnerVolumes(identity, deployment, ownerPin);
                Require(await client.CreateOwnerVolumeAsync(scope, client.PrepareOwnerVolume(scope, volume, volumePass), ct) == V8OwnerVolumeCreation.Created, "volume");
                var vol = await client.ReadOwnOwnerVolumeAsync(scope, volume, ct) ?? throw new InvalidDataException("owner volume");
                seedScope = await SeedAsync(name); removedScope = await SeedAsync("delete.bin");
                await setupHost.StopAsync(ct);
                async Task<V8PinnedReadScope> SeedAsync(string leaf)
                {
                    using var input = new MemoryStream(original, writable: false);
                    var draft = await client.PrepareNamedOwnerRootFileAsync(scope, vol, leaf, input, input.Length,
                        volumePass, phrase, ct, chunkSize: 65536);
                    await client.BeginOwnerFileSaveAsync(scope, draft, ct);
                    for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(scope, draft, i, ct);
                    Require((await client.CommitOwnerFileSaveAsync(scope, draft, ct)).Generation == 1, "seed generation");
                    return new(draft.File, 1);
                }
            }
            await using (var writing = BuildHttps(writes: true, normalWriter: true))
            {
                await writing.StartAsync(ct);
                using var client = await LoginOwnerAsync(writing, normalWriter: true);
                using var verifier = await LoginOwnerAsync(writing, normalWriter: true);
                var identity = await client.GetOwnAsync(ct) ?? throw new InvalidDataException("normal identity");
                Require(client.IsVerifiedNormalWriterSession, "normal writer capability");
                var login = client.BindOwnerVolumes(identity, deployment, ownerPin);
                var vol = await client.ReadOwnOwnerVolumeAsync(login, volume, ct) ?? throw new InvalidDataException("normal volume");
                int picks = 0;
                Func<CancellationToken, Task<V8OwnerSaveWindow.Source?>>? select = _actualPicker ? null : token =>
                {
                    token.ThrowIfCancellationRequested();
                    var path = paths[picks++];
                    var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
                    return Task.FromResult<V8OwnerSaveWindow.Source?>(new(stream, stream.Length, name));
                };
                var dialog = new V8OwnerSaveWindow(client, login, vol, lifecycle.Token, select);
                var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                dialog.Opened += async (_, _) =>
                {
                    try { await UseUiAsync(dialog, verifier); done.TrySetResult(); }
                    catch (Exception ex) { done.TrySetException(ex); }
                    finally { dialog.Close(); }
                };
                var closed = dialog.ShowDialog(ownerWindow);
                try { await done.Task.WaitAsync(ct); await closed.WaitAsync(ct); }
                finally { if (dialog.IsVisible) dialog.Close(); }
                Require(picks == (_actualPicker ? 0 : 3), "expected source selection mode");
                if (OperatingSystem.IsMacOS()) await VerifyMacManagedWriterAsync(client, verifier, login, vol);
                await writing.StopAsync(ct);
            }
            string pair = Path.Combine(root.FullName, "desktop-independent-pair");
            await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"), pair,
                new V8ExpectedSnapshot(deployment, volume, 1, revision), ownerPin, ct);
            dbPath = Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            await using (var reopened = BuildHttps(writes: false))
            {
                await reopened.StartAsync(ct);
                using var verifier = await LoginOwnerAsync(reopened);
                await VerifyFinalAsync(verifier);
                if (macScope is not null)
                    Console.WriteLine($"V8_MAC_MANAGED_WRITER_INDEPENDENT_RESTORE SHA={Convert.ToHexString(SHA256.HashData(macOracle!))} BYTES={macOracle!.Length} NO_NATIVE_MOUNT");
                Console.WriteLine($"V8_NATIVE_DESKTOP_NORMAL_INDEPENDENT_G3_SHA {Convert.ToHexString(SHA256.HashData(bodies[2]))} BYTES={bodies[2].Length} REMOVED_SCOPE_DENIED");
                await reopened.StopAsync(ct);
            }
            Console.WriteLine(_actualPicker ? "V8_NATIVE_DESKTOP_NORMAL_UI_PASS REAL_HTTPS CONTROLS ACTUAL_FILE_PICKER NO_MOUNT_CLAIM"
                : "V8_NATIVE_DESKTOP_NORMAL_UI_PASS REAL_HTTPS CONTROLS SYNTHETIC_FILE_SOURCE NO_MOUNT_CLAIM");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey); CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(volumePass);
            foreach (var body in bodies) CryptographicOperations.ZeroMemory(body);
            if (macOracle is not null) CryptographicOperations.ZeroMemory(macOracle);
            root.Delete(recursive: true);
        }

        async Task UseUiAsync(V8OwnerSaveWindow dialog, CistaNasV8SigningIdentityClient verifier)
        {
            Require(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero, "native window handle");
            TextBox password = Find<TextBox>("VolumePassword"), signing = Find<TextBox>("SigningPassword"), destination = Find<TextBox>("NamespaceDestination");
            Require(password.PasswordChar == '*' && signing.PasswordChar == '*', "masked passwords");
            var list = Find<ListBox>("NormalNamespaceList"); var status = Find<TextBlock>("Status");
            var prepared = Find<SelectableTextBlock>("Prepared"); var panel = Find<StackPanel>("SavePanel");
            Require(Find<StackPanel>("NormalActions").IsVisible, "normal writer controls");
            await RefreshAsync();
            await PrepareDirectoryAsync("docs");
            await ClickAsync("CancelNormal", () => !Find<Button>("CancelNormal").IsVisible);
            await RefreshAsync(); Require(!Contains("[フォルダー] docs"), "cancelled directory never published");
            await CreateAsync("docs"); await CreateAsync("docs/work");
            for (int i = 0; i < 3; i++)
            {
                bool first = i == 0;
                Select(first ? "[フォルダー] docs/work" : $"[ファイル] docs/work/{name}（世代 {i}）");
                Passwords();
                if (_actualPicker) Console.WriteLine($"V8_DESKTOP_ACTUAL_PICK_G{i + 1} PID={Environment.ProcessId} PATH={paths[i]}");
                await ClickAsync(first ? "PickInFolder" : "PickNormalReplacement", () => Find<Button>("Send").IsEnabled, _actualPicker ? 90 : 45);
                Require(string.IsNullOrEmpty(password.Text) && string.IsNullOrEmpty(signing.Text), "file prepare passwords cleared");
                Require(prepared.Text?.Contains($"docs/work/{name}", StringComparison.Ordinal) == true, "exact nested destination");
                await ClickAsync("Send", () => status.Text?.Contains(first ? "共有用署名の保存を確認" : "名前を変えずに置換しました", StringComparison.Ordinal) == true);
                await RefreshAsync();
                var snapshot = await ReadAsync(verifier);
                var entry = snapshot.Entries.Single(e => e.RelativePath == $"docs/work/{name}");
                Require(entry.FileScope!.ContentGeneration == i + 1 && (nestedScope is null || nestedScope.File == entry.FileScope.File), "same file scope and generation");
                nestedScope = entry.FileScope;
                await CheckFileAsync(verifier, snapshot, $"docs/work/{name}", nestedScope, bodies[i]);
                await CheckFileAsync(verifier, snapshot, name, seedScope!, original);
                Console.WriteLine($"V8_NATIVE_DESKTOP_NORMAL_G{i + 1}_SHA {Convert.ToHexString(SHA256.HashData(bodies[i]))} BYTES={bodies[i].Length}");
            }
            await OperateAsync("PrepareMove", "[フォルダー] docs", "Archive");
            await OperateAsync("PrepareMove", $"[ファイル] Archive/work/{name}（世代 3）", "Archive/work/Renamed.bin");
            Select("[フォルダー] Archive"); Passwords();
            await ClickAsync("PrepareRemove", () => status.Text?.StartsWith("操作を準備できません", StringComparison.Ordinal) == true);
            Require(!Find<Button>("ConfirmNamespace").IsEnabled, "nonempty folder refusal");
            var live = await ReadAsync(verifier); deletedEntry = live.Entries.Single(e => e.RelativePath == "delete.bin");
            await OperateAsync("PrepareRemove", "[ファイル] delete.bin（世代 1）", null);
            await CreateAsync("Empty"); await OperateAsync("PrepareRemove", "[フォルダー] Empty", null);
            var final = await ReadAsync(verifier); revision = final.CatalogRevision;
            await VerifyFinalAsync(verifier);
            Require(string.IsNullOrEmpty(password.Text) && string.IsNullOrEmpty(signing.Text), "final passwords cleared");
            Console.WriteLine("V8_NATIVE_DESKTOP_NORMAL_NAMES_MOVED_NONEMPTY_REFUSED_FILE_AND_EMPTY_DIR_REMOVED");

            T Find<T>(string n) where T : Control => dialog.FindControl<T>(n) ?? throw new InvalidDataException($"control {n}");
            void Passwords() { password.Text = Encoding.UTF8.GetString(volumePass); signing.Text = Encoding.UTF8.GetString(phrase); }
            bool Contains(string label) => list.Items.Cast<object>().Any(x => x.ToString() == label);
            void Select(string label) => list.SelectedItem = list.Items.Cast<object>().Single(x => x.ToString() == label);
            async Task ClickAsync(string control, Func<bool> finished, int seconds = 45)
            {
                var button = Find<Button>(control); button.BringIntoView();
                Require(button.IsEffectivelyVisible && button.IsEffectivelyEnabled, $"visible enabled {control}");
                new ButtonAutomationPeer(button).Invoke();
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(TimeSpan.FromSeconds(seconds));
                while (!panel.IsEnabled || !finished()) await Task.Delay(25, deadline.Token);
            }
            async Task RefreshAsync()
            {
                password.Text = Encoding.UTF8.GetString(volumePass);
                await ClickAsync("ListExisting", () => status.Text?.Contains("署名付き一覧を照合しました", StringComparison.Ordinal) == true);
            }
            async Task PrepareDirectoryAsync(string path)
            {
                destination.Text = path; Passwords();
                await ClickAsync("PrepareDirectory", () => Find<Button>("ConfirmNamespace").IsEnabled);
            }
            async Task CreateAsync(string path)
            {
                await PrepareDirectoryAsync(path); await ConfirmAsync(); Require(Contains($"[フォルダー] {path}"), "new directory listed");
            }
            async Task OperateAsync(string button, string label, string? to)
            {
                Select(label); destination.Text = to ?? ""; Passwords();
                await ClickAsync(button, () => Find<Button>("ConfirmNamespace").IsEnabled); await ConfirmAsync(); Require(!Contains(label), "old path absent");
            }
            async Task ConfirmAsync()
            {
                Require(string.IsNullOrEmpty(password.Text) && string.IsNullOrEmpty(signing.Text), "namespace password cleared");
                await ClickAsync("ConfirmNamespace", () => status.Text?.Contains("操作を確認しました", StringComparison.Ordinal) == true);
                await RefreshAsync();
            }
        }

        // Exercise the real signed normal writer on macOS without allocating a
        // native callback table. Native macFUSE activation remains separately gated.
        async Task VerifyMacManagedWriterAsync(CistaNasV8SigningIdentityClient client,
            CistaNasV8SigningIdentityClient verifier, V8OwnerVolumesSession login, V8OwnOwnerVolume vol)
        {
            const int initialSize = 1048576 + 37;
            string firstPath = "/mac-managed.bin";
            var mount = root.CreateSubdirectory("mac-managed-private");
            mount.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
            byte[] g1 = new byte[initialSize];
            patch.CopyTo(g1, 0); patch.CopyTo(g1, initialSize - patch.Length);
            async Task<V8FuseVerifiedOwnerMount> OpenAsync() => await V8FuseVerifiedOwnerMount.OpenAsync(
                mount.FullName, true, client, login, vol, enrollment.Card,
                _ => ValueTask.FromResult(volumePass.ToArray()), _ => ValueTask.FromResult(phrase.ToArray()),
                ct, ct, readOnly: false, platform: E2eeFusePlatform.MacFuse,
                allowRootCreate: true, allowRootMkdir: true, allowNestedMkdir: true, allowNestedFileCreate: true,
                allowFileMove: true, allowFileUnlink: true, allowDirectoryMutation: true, allowFileReplace: true,
                allowBoundedRandomReplacement: true, allowPrivateDifferentialReplacement: true,
                allowVolumeDifferentialReplacement: true, allowInitialOverlayCreate: true, resolvedStreams: true);
            await using (var session = await OpenAsync())
            {
                var backend = session.Projection;
                Require(!backend.Options.ReadOnly && !backend.Options.AllowOther && !backend.Options.CommitOnRelease
                    && backend.Options.Platform == E2eeFusePlatform.MacFuse, "verified macOS managed writer flags");
                var callbacks = new V8MacFuse54Callbacks(backend,
                    _ => Task.FromResult((Total: 8UL * 1024 * 1024, Available: 7UL * 1024 * 1024)), ct);
                await Task.Run(() =>
                {
                    // Only the hosted CI's exact extracted, signed vendor dylib
                    // and linked bridge are used. Never attach a native mount.
                    string? bridge = Environment.GetEnvironmentVariable("CISTANAS_QA_MAC54_BRIDGE");
                    string? library = Environment.GetEnvironmentVariable("CISTANAS_QA_MAC54_VENDOR");
                    string? framework = Environment.GetEnvironmentVariable("CISTANAS_QA_MAC54_FRAMEWORK");
                    if (bridge is not null || library is not null || framework is not null)
                    {
                        Require(bridge is not null && library is not null && framework is not null, "complete native qualification set");
                        using var native = new V8MacFuse54NativeQualification(bridge!, callbacks);
                        native.Verify(library!, framework!);
                        GC.Collect(); GC.WaitForPendingFinalizers();
                        native.Verify(library!, framework!); // delegates survive collection
                        native.Stop(); native.Stop();
                        Require(!callbacks.Ready.IsCompleted, "qualification must not signal native mount");
                        Console.WriteLine("V8_MACFUSE54_MANAGED_NATIVE_TABLE_RUNTIME_IDENTITY_LIFETIME NO_NATIVE_MOUNT");
                    }
                    nint path = Marshal.StringToCoTaskMemUTF8(firstPath);
                    nint bytes = Marshal.AllocHGlobal(patch.Length);
                    try
                    {
                        Marshal.Copy(patch, 0, bytes, patch.Length);
                        Require(callbacks.Open(0, path, 1 | 2 | 4 | 8, out ulong h) == 0 && h != 0, "Mac callback G1 create");
                        try
                        {
                            Require(callbacks.Write(0, h, bytes, (uint)patch.Length, initialSize - patch.Length) == 0, "Mac callback tail");
                            Require(callbacks.Write(0, h, bytes, (uint)patch.Length, 0) == 0, "Mac callback head");
                            Require(callbacks.Fsync(0, h) == 0, "Mac callback G1 fsync");
                        }
                        finally { Require(callbacks.Release(0, h) == 0, "Mac callback G1 release"); }
                    }
                    finally { Marshal.FreeHGlobal(bytes); Marshal.FreeCoTaskMem(path); }
                }, ct);
                var verified = await ReadAsync(verifier);
                var scope1 = verified.Entries.Single(x => x.RelativePath == firstPath[1..]).FileScope!;
                Require(scope1.ContentGeneration == 1, "Mac managed G1");
                await CheckFileAsync(verifier, verified, firstPath[1..], scope1, g1);
                await Task.Run(() =>
                {
                    nint from = Marshal.StringToCoTaskMemUTF8(firstPath), to = Marshal.StringToCoTaskMemUTF8("/" + macPath);
                    try { Require(callbacks.Rename(0, from, to, 0) == 0, "Mac callback move"); }
                    finally { Marshal.FreeCoTaskMem(from); Marshal.FreeCoTaskMem(to); }
                }, ct);
                macScope = scope1;
            }
            // A separately opened managed projection negotiates the signed G1
            // and uses the same random differential and truncate/extend path.
            await using (var session = await OpenAsync())
            {
                var backend = session.Projection;
                Require((await backend.GetAttrAsync("/" + macPath, ct)).Length == initialSize, "Mac managed reopen G1");
                var callbacks = new V8MacFuse54Callbacks(backend,
                    _ => Task.FromResult((Total: 8UL * 1024 * 1024, Available: 7UL * 1024 * 1024)), ct);
                int shrunk = initialSize - 4096, expanded = initialSize + 31;
                macOracle = new byte[expanded];
                g1.AsSpan(0, shrunk).CopyTo(macOracle);
                patch.AsSpan(0, 128).CopyTo(macOracle.AsSpan(1048576 - 64));
                await Task.Run(() =>
                {
                    nint path = Marshal.StringToCoTaskMemUTF8("/" + macPath);
                    nint bytes = Marshal.AllocHGlobal(128);
                    try
                    {
                        Marshal.Copy(patch, 0, bytes, 128);
                        Require(callbacks.Open(0, path, 1 | 2, out ulong h) == 0 && h != 0, "Mac callback G2 open");
                        try
                        {
                            Require(callbacks.Truncate(0, path, h, shrunk) == 0, "Mac callback shrink");
                            Require(callbacks.Truncate(0, path, h, expanded) == 0, "Mac callback expand");
                            Require(callbacks.Write(0, h, bytes, 128, 1048576 - 64) == 0, "Mac callback random");
                            Require(callbacks.Flush(0, h) == 0, "Mac callback G2 flush");
                        }
                        finally { Require(callbacks.Release(0, h) == 0, "Mac callback G2 release"); }
                        Require(callbacks.Open(0, path, 1, out ulong read) == 0 && read != 0, "Mac callback read reopen");
                        try
                        {
                            Require(callbacks.Read(0, read, bytes, 128, 1048576 - 64, out uint count) == 0 && count == 128,
                                "Mac callback read exact count");
                            byte[] actual = new byte[128];
                            Marshal.Copy(bytes, actual, 0, actual.Length);
                            Require(actual.SequenceEqual(patch.Take(128)), "Mac callback read exact bytes");
                        }
                        finally { Require(callbacks.Release(0, read) == 0, "Mac callback read release"); }
                    }
                    finally { Marshal.FreeHGlobal(bytes); Marshal.FreeCoTaskMem(path); }
                }, ct);
                Console.WriteLine("V8_MAC_MANAGED_CALLBACKS_G1_G2_CREATE_WRITE_FSYNC_MOVE_TRUNCATE_FLUSH_READ NO_NATIVE_MOUNT");
                var verified = await ReadAsync(verifier);
                var scope2 = verified.Entries.Single(x => x.RelativePath == macPath).FileScope!;
                Require(scope2.ContentGeneration == 2 && scope2.File == macScope!.File, "Mac managed consecutive G2");
                macScope = scope2; revision = verified.CatalogRevision;
                await CheckFileAsync(verifier, verified, macPath, scope2, macOracle);
                Require(!mount.EnumerateFileSystemInfos().Any(), "managed fixture must not attach a native mount");
                Console.WriteLine($"V8_MAC_MANAGED_WRITER_G1_G2_RANDOM_TRUNCATE_MOVE SHA={Convert.ToHexString(SHA256.HashData(macOracle))} BYTES={macOracle.Length} NO_NATIVE_MOUNT");
            }
        }

        async Task<V8VerifiedNamespace> ReadAsync(CistaNasV8SigningIdentityClient client)
        {
            var state = await client.GetOwnAsync(ct) ?? throw new InvalidDataException("verify identity");
            var bound = client.BindOwnerVolumes(state, deployment, ownerPin);
            var vol = await client.ReadOwnOwnerVolumeAsync(bound, volume, ct) ?? throw new InvalidDataException("verify volume");
            using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
            byte[] group = unlocked.Borrow().ToArray();
            try { return await client.ListVerifiedOwnerNamespaceAsync(bound, enrollment.Card, volume, 1, group, ct, ct: ct)
                ?? throw new InvalidDataException("signed list"); }
            finally { CryptographicOperations.ZeroMemory(group); }
        }
        async Task CheckFileAsync(CistaNasV8SigningIdentityClient client, V8VerifiedNamespace snapshot, string path, V8PinnedReadScope expected, byte[] oracle)
        {
            var entry = snapshot.Entries.Single(e => e.RelativePath == path);
            Require(entry.FileScope == expected, "file scope differs");
            var bound = client.BindOwnerVolumes((await client.GetOwnAsync(ct))!, deployment, ownerPin);
            var vol = (await client.ReadOwnOwnerVolumeAsync(bound, volume, ct))!;
            using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
            byte[] group = unlocked.Borrow().ToArray(); byte[] buffer = new byte[V8PinnedFileReader.MaxReadBytes];
            try
            {
                using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(bound, expected, entry.VerifiedMetadata!, group, ct);
                Require(reader.Length == oracle.Length, "actual length differs");
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                for (long at = 0; at < reader.Length;)
                {
                    int n = await reader.ReadAsync(at, buffer.AsMemory(0, (int)Math.Min(buffer.Length, reader.Length - at)), ct);
                    Require(n > 0, "pinned body ended early"); hash.AppendData(buffer, 0, n); at += n;
                }
                Require(hash.GetHashAndReset().SequenceEqual(SHA256.HashData(oracle)), "actual SHA differs");
            }
            finally { CryptographicOperations.ZeroMemory(group); CryptographicOperations.ZeroMemory(buffer); }
        }
        async Task VerifyFinalAsync(CistaNasV8SigningIdentityClient client)
        {
            var snapshot = await ReadAsync(client);
            Require(snapshot.CatalogRevision == revision, "restored revision differs");
            var expectedPaths = new List<string> { "Archive", "Archive/work", "Archive/work/Renamed.bin", name };
            if (macScope is not null) expectedPaths.Add(macPath);
            Require(snapshot.Entries.Select(e => e.RelativePath).ToHashSet(StringComparer.Ordinal).SetEquals(expectedPaths), "final namespace differs");
            if (macScope is not null) await CheckFileAsync(client, snapshot, macPath, macScope, macOracle!);
            await CheckFileAsync(client, snapshot, name, seedScope!, original);
            await CheckFileAsync(client, snapshot, "Archive/work/Renamed.bin", nestedScope!, bodies[2]);
            var login = client.BindOwnerVolumes((await client.GetOwnAsync(ct))!, deployment, ownerPin);
            var vol = (await client.ReadOwnOwnerVolumeAsync(login, volume, ct))!;
            using var unlocked = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
            byte[] group = unlocked.Borrow().ToArray();
            try
            {
                try
                {
                    using var forbidden = await client.OpenVerifiedOwnerPinnedFileAsync(login, removedScope!, deletedEntry!.VerifiedMetadata!, group, ct);
                    throw new InvalidDataException("deleted scope still accessible");
                }
                catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }
        async Task<CistaNasV8SigningIdentityClient> LoginOwnerAsync(WebApplication host, bool normalWriter = false)
        {
            var endpoint = new Uri(host.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.Single());
            if (normalWriter) endpoint = new UriBuilder(endpoint) { Host = "localhost" }.Uri;
            using var http = new HttpClient(PinFixture()) { BaseAddress = endpoint };
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, pw));
            response.EnsureSuccessStatusCode();
            var reply = (await response.Content.ReadFromJsonAsync<LoginResponse>(cancellationToken: ct) ?? throw new InvalidDataException("login response"));
            return new CistaNasV8SigningIdentityClient(endpoint, reply.AccessToken, PinFixture());
        }

        HttpClientHandler PinFixture() => new()
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (request, peer, _, errors) =>
                request.RequestUri is { IsLoopback: true, Scheme: "https" } && peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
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
