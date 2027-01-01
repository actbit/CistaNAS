using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation.Peers;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Services;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8PgWindowsGuiWriterFactAttribute : FactAttribute
{
    public V8PgWindowsGuiWriterFactAttribute()
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_ORIGIN")) ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CA")))
            Skip = "Requires an explicitly configured disposable stock PG/SeaweedFS HTTPS fixture and native Dokan.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8PgWindowsGuiWriterFact]
    [Trait("Category", "RequiresDokan")]
    public async Task PostgreSqlNormalWindowsGuiMountCreatesSparseFileAndRemounts()
    {
        Assert.True(OperatingSystem.IsWindows());
        static string Required(string key) => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_" + key)
            ?? throw new InvalidOperationException("Missing isolated PG GUI fixture: " + key);
        var origin = new Uri(Required("ORIGIN"));
        Assert.True(origin.IsLoopback && origin.Scheme == "https");
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(Required("CA")));
        byte[] volumePassword = Convert.FromBase64String(Required("VOLUME_PASSWORD"));
        byte[] communicationPassword = Convert.FromBase64String(Required("COMMUNICATION_PASSWORD"));
        bool mixed = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_MIXED_SPARSE") == "1";
        bool riskBoundaries = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_BOUNDARIES") == "1";
        bool riskRandom = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_RANDOM") == "1";
        Assert.False(riskRandom && riskBoundaries);
        Assert.False((riskBoundaries || riskRandom) && !mixed);
        // Only the separate hosted synthetic mixed case expands the oracle.
        if (mixed) Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        int size = mixed ? 17 * 1048576 + 37 : 1048576 + 37;
        byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
        byte[] oracle = new byte[size];
        patch.CopyTo(oracle, 0);
        patch.CopyTo(oracle, size - patch.Length);
        string user = Required("OWNER");
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CROSS_PEER") is not null ? 6 : riskBoundaries || riskRandom || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD") is not null ? 15 : mixed ? 6 : 3));
        try
        {
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CROSS_PEER") is { } crossPeer)
            {
                var fixture = new GuiMountFixture(origin, user, Required("LOGIN_PASSWORD"), Guid.Parse(Required("DEPLOYMENT")),
                    Guid.Parse(Required("VOLUME")), new V8SlotSignerPin(user, Required("FINGERPRINT")),
                    "same-name-separate-volume.bin", volumePassword, communicationPassword, [], 0, [], 0, stop.Token);
                HttpMessageHandler Handler()
                {
                    var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
                        RevocationMode = X509RevocationMode.NoCheck, VerificationFlags = X509VerificationFlags.NoFlag };
                    policy.CustomTrustStore.Add(ca);
                    var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
                    handler.SslOptions.CertificateChainPolicy = policy;
                    return handler;
                }
                await ExerciseCrossVolumeNativeAsync(fixture, Guid.Parse(crossPeer), int.Parse(Required("CROSS_GENERATION")),
                    (f, exercise) => WithSeparateWindowsMountAsync(f, Handler, exercise, false));
                return;
            }
            await UseWindowsStockPgGuiAsync(new(origin, user, Required("LOGIN_PASSWORD"),
                Guid.Parse(Required("DEPLOYMENT")), Guid.Parse(Required("VOLUME")),
                new V8SlotSignerPin(user, Required("FINGERPRINT")), mixed ? "pg-mixed-windows-sparse.bin" : "pg-native-gui-sparse.bin",
                volumePassword, communicationPassword, patch, size - patch.Length,
                SHA256.HashData(oracle), size, stop.Token), ca, mixed, riskBoundaries, riskRandom);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumePassword);
            CryptographicOperations.ZeroMemory(communicationPassword);
        }
    }

    private static async Task WithSeparateWindowsMountAsync(GuiMountFixture fixture, Func<HttpMessageHandler> createHandler,
        Func<string, Task> exercise, bool expectCloseFailure)
    {
        var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string letter = Enumerable.Range('T', 'Z' - 'T' + 1).Reverse()
            .Select(c => ((char)c).ToString()).First(c => !occupied.Contains(c));
        string mount = letter + @":\";
        Assert.False(Directory.Exists(mount));
        using var login = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
        using var http = new HttpClient(createHandler()) { BaseAddress = fixture.Origin };
        string token = await new CistaNasApiClient(http).LoginAsync(fixture.UserName, fixture.LoginPassword, fixture.Stop);
        using var client = new CistaNasV8SigningIdentityClient(fixture.Origin, token, createHandler());
        var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(fixture.Stop));
        var owner = client.BindOwnerVolumes(identity, fixture.DeploymentId, fixture.Pin);
        await client.ConfirmNormalResolvedWriterModeAsync(owner, fixture.Stop);
        var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(owner, fixture.VolumeId, fixture.Stop));
        var service = new MountService();
        string mountKey = "qa-concurrent-native-peer";
        try
        {
            var observation = await service.MountV8OwnerWritableAsync(mountKey, letter + ":", client, identity, owner, volume,
                identity.Enrollment!.Card, fixture.VolumePassword, fixture.CommunicationPassword, login.Token);
            Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
            await exercise(mount);
            if (expectCloseFailure)
            {
                await observation.CloseFailure.WaitAsync(TimeSpan.FromSeconds(10), fixture.Stop);
                Assert.True(observation.CloseFailure.IsCompletedSuccessfully);
                // The failed mount must actually surface its fail-closed state.
                Console.WriteLine("V8_RISK_NATIVE_CONCURRENT_WINDOWS_CLOSE_FAILURE_SIGNAL");
            }
            else Assert.False(observation.CloseFailure.IsCompleted);
        }
        finally
        {
            if (service.IsMounted(mountKey)) await service.UnmountAllAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while (Directory.Exists(mount)) await Task.Delay(50, deadline.Token);
        }
    }

    private static async Task UseWindowsStockPgGuiAsync(GuiMountFixture fixture, X509Certificate2 ca, bool mixed, bool riskBoundaries, bool riskRandom)
    {
        string? crashMode = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_R264_MODE");
        if (crashMode is not null)
        {
            Assert.True(mixed && !riskBoundaries && !riskRandom
                && (crashMode is "crash" or "reopen")
                && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        }
        bool auditProfile = mixed && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_R272_PROFILE_AUDIT") == "1";
        if (auditProfile)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string isolatedTemp = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_R272_TEMP_ROOT") ?? "";
            Assert.True(Path.IsPathFullyQualified(isolatedTemp) && Directory.Exists(isolatedTemp)
                && Path.TrimEndingDirectorySeparator(Path.GetFullPath(isolatedTemp))
                    .Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath())), StringComparison.OrdinalIgnoreCase));
            AuditAppProfile(expectSaved: false);
        }
        // Refuse every already-assigned drive, including not-ready and protected
        // drives. Only an otherwise unused T-Z drive can be touched.
        var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string letter = Enumerable.Range('T', 'Z' - 'T' + 1).Reverse()
            .Select(c => ((char)c).ToString()).First(c => !occupied.Contains(c));
        if (crashMode == "reopen")
        {
            string exactLetter = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_R264_DRIVE") ?? "";
            Assert.True(exactLetter.Length == 1 && exactLetter[0] is >= 'T' and <= 'Z' && !occupied.Contains(exactLetter));
            letter = exactLetter;
        }
        string mount = letter + @":\";
        Assert.False(Directory.Exists(mount));
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD") is { } legacy)
        {
            for (int iteration = 0; iteration < 2; iteration++)
            {
                using var http = new HttpClient(CreateHandler()) { BaseAddress = fixture.Origin, Timeout = TimeSpan.FromMinutes(2) };
                var api = new CistaNasApiClient(http);
                api.SetToken(await api.LoginAsync(fixture.UserName, fixture.LoginPassword, fixture.Stop));
                var service = new MountService();
                try
                {
                    await service.MountE2eeAsync(LegacyNativeVolume, letter + ":", api, fixture.UserName, legacy, legacy);
                    Assert.True(Directory.Exists(mount));
                    ExerciseLegacyNativeBoundaryFiles(mount, iteration);
                }
                finally
                {
                    if (service.IsMounted(LegacyNativeVolume)) await service.UnmountAsync(LegacyNativeVolume);
                }
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(30));
                while (Directory.Exists(mount)) await Task.Delay(50, deadline.Token);
            }
        }
        using var uiDone = new CancellationTokenSource();
        MainViewModel? model = null;
        MainWindow? main = null;
        V8OwnerVolumesWindow? window = null;
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<CistaNAS.Client.App>().UsePlatformDetect().SetupWithoutStarting();
                ready.TrySetResult();
                Dispatcher.UIThread.MainLoop(uiDone.Token);
            }
            catch (Exception ex) { ready.TrySetException(ex); }
        }) { IsBackground = true };
        ui.SetApartmentState(ApartmentState.STA);
        ui.Start();
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(20), fixture.Stop);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                model = new MainViewModel(uri => new HttpClient(CreateHandler()) { BaseAddress = uri },
                    connectV8: (uri, token) => new CistaNasV8SigningIdentityClient(uri, token, CreateHandler()));
                main = new MainWindow { DataContext = model };
                main.Show();
                main.FindControl<TextBox>("MainServerUrl")!.Text = fixture.Origin.AbsoluteUri;
                Click(main, "MainConnect");
            });
            await WaitAsync("main connect", () => model!.InitializeCommand.ExecutionTask?.IsCompletedSuccessfully == true && model.HasUsers);
            await LoginAsync();
            string path = Path.Combine(mount, fixture.RelativePath);
            // Independent plain-byte oracle for each mounted generation.
            byte[] expected = new byte[fixture.Size];
            fixture.Patch.CopyTo(expected, 0);
            fixture.Patch.CopyTo(expected, fixture.Offset);
            Assert.Equal(fixture.ExpectedSha, SHA256.HashData(expected));
            if (crashMode is not null)
            {
                // Read the already committed G3 through the actual normal app
                // mount; no sacrificial writes or real user files.
                expected[12345] = 0x55; expected[16 * 1048576 + 7] = 0x77;
                string expectedG3 = Convert.ToHexString(SHA256.HashData(expected));
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("DriveLetter")!.Text = letter + ":";
                    window.FindControl<TextBox>("DriveVolumePassword")!.Text = Encoding.UTF8.GetString(fixture.VolumePassword);
                    window.FindControl<TextBox>("DriveCommunicationPassword")!.Text = Encoding.UTF8.GetString(fixture.CommunicationPassword);
                    Click(window, "MountDrive");
                });
                await WaitAsync("R264 actual signed native mount", () =>
                    window!.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text?.StartsWith("読み書き:", StringComparison.Ordinal) == true);
                Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Assert.True(string.IsNullOrEmpty(window!.FindControl<TextBox>("DriveVolumePassword")!.Text));
                    Assert.True(string.IsNullOrEmpty(window.FindControl<TextBox>("DriveCommunicationPassword")!.Text));
                });
                await using (var file = File.OpenRead(path))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    Assert.Equal(expectedG3, Convert.ToHexString(await SHA256.HashDataAsync(file, fixture.Stop)));
                }
                if (crashMode == "crash")
                {
                    string readyPath = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_R264_READY") ?? "";
                    Assert.True(Path.IsPathFullyQualified(readyPath)
                        && Path.GetFileName(readyPath) == "ready.json"
                        && Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(readyPath)!)
                            .Equals(Path.TrimEndingDirectorySeparator(Path.GetTempPath()), StringComparison.OrdinalIgnoreCase)
                        && !File.Exists(readyPath));
                    string staging = readyPath + ".tmp";
                    using (var stream = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] marker = JsonSerializer.SerializeToUtf8Bytes(new { Pid = Environment.ProcessId, Letter = letter, Sha = expectedG3 });
                        stream.Write(marker); stream.Flush(flushToDisk: true);
                    }
                    File.Move(staging, readyPath);
                    await Task.Delay(Timeout.InfiniteTimeSpan, fixture.Stop);
                    throw new IOException("Expected isolated parent to terminate the dedicated child.");
                }
                Task? crashSignout = null;
                await Dispatcher.UIThread.InvokeAsync(() => { crashSignout = model!.LogoutCommand.ExecuteAsync(null); });
                await crashSignout!;
                await WaitAsync("R264 normal reopened logout", () => !window!.IsVisible && !model!.IsLoggedIn
                    && !model.IsBusy && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                await WaitDetachedAsync(fixture.Stop);
                Console.WriteLine($"V8_R264_WINDOWS_REOPEN_G3_FULL_SHA={expectedG3} SAME_DRIVE DETACHED_LOGOUT");
                return;
            }
            for (int iteration = 0; iteration < 3; iteration++)
            {
                if (iteration == 2) await LoginAsync();
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Assert.False(Directory.Exists(mount));
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("DriveLetter")!.Text = letter + ":";
                    var password = window.FindControl<TextBox>("DriveVolumePassword")!;
                    var communication = window.FindControl<TextBox>("DriveCommunicationPassword")!;
                    Assert.True(communication.IsVisible);
                    Assert.Equal('*', password.PasswordChar);
                    Assert.Equal('*', communication.PasswordChar);
                    password.Text = Encoding.UTF8.GetString(fixture.VolumePassword);
                    communication.Text = Encoding.UTF8.GetString(fixture.CommunicationPassword);
                    Assert.Equal("読み書きドライブを開く", window.FindControl<Button>("MountDrive")!.Content);
                    Click(window, "MountDrive");
                });
                await WaitAsync("native writable attach", () =>
                    window!.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text?.StartsWith("読み書き:", StringComparison.Ordinal) == true);
                Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Assert.True(string.IsNullOrEmpty(window!.FindControl<TextBox>("DriveVolumePassword")!.Text));
                    Assert.True(string.IsNullOrEmpty(window.FindControl<TextBox>("DriveCommunicationPassword")!.Text));
                });
                if (iteration == 0)
                {
                    using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                    file.SetLength(fixture.Size);
                    file.Position = fixture.Offset;
                    file.Write(fixture.Patch);
                    file.Position = 0;
                    file.Write(fixture.Patch);
                    file.Flush(flushToDisk: true);
                }
                else if (mixed && iteration == 1
                    && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_PINNED_READ") == "1")
                {
                    await ExerciseNativePinnedReadAsync(fixture, path, CreateHandler);
                    expected[12345] = 0x55;
                }
                else if (mixed)
                {
                    // Separate actual native random-offset edits, each on a
                    // newly mounted handle and one explicit fsync.
                    int offset = iteration == 1 ? 12345 : 16 * 1048576 + 7;
                    byte value = iteration == 1 ? (byte)0x55 : (byte)0x77;
                    using var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    file.Position = offset;
                    file.WriteByte(value);
                    file.Flush(flushToDisk: true);
                    expected[offset] = value;
                }
                await using (var file = File.OpenRead(path))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    byte[] sha = await SHA256.HashDataAsync(file, fixture.Stop);
                    Assert.Equal(mixed ? SHA256.HashData(expected) : fixture.ExpectedSha, sha);
                    Console.WriteLine(mixed
                        ? $"V8_MIXED_WINDOWS_NATIVE_G{iteration + 1}_SHA {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}"
                        : $"V8_PG_NORMAL_GUI_NATIVE_G1_SHA {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}");
                }
                if (riskRandom && NativeFolderCreateRaceRequested)
                    await ExerciseNativeFolderCreateRaceAsync(mount, iteration, (exercise, failed) => WithSeparateWindowsMountAsync(fixture, CreateHandler, exercise, failed));
                else if (riskRandom && NativeDeleteSaveRiskRequested)
                    await ExerciseNativeDeleteSaveRiskAsync(mount, iteration, (exercise, failed) => WithSeparateWindowsMountAsync(fixture, CreateHandler, exercise, failed));
                else if (riskRandom && NativeMoveSaveRiskRequested)
                    await ExerciseNativeMoveSaveRiskAsync(mount, iteration, (exercise, failed) => WithSeparateWindowsMountAsync(fixture, CreateHandler, exercise, failed));
                else if (riskRandom && NativeConcurrentRiskRequested)
                    await ExerciseNativeConcurrentRisksAsync(mount, iteration, (exercise, failed) => WithSeparateWindowsMountAsync(fixture, CreateHandler, exercise, failed));
                else if (riskRandom) ExerciseNativeRandomRisks(mount, iteration);
                if (riskBoundaries)
                {
                    int[] lengths = [0, 1, 1048575, 1048576, 1048577, 2097151, 2097152, 2097153];
                    for (int i = 0; i < lengths.Length; i++)
                    {
                        int length = lengths[i];
                        string boundaryPath = Path.Combine(mount, $"risk-native-{i + 1:D3}.bin");
                        byte[] oracle = new byte[length];
                        for (int n = 0; n < length; n++)
                            oracle[n] = unchecked((byte)(n * 53 + (n >> 10) * 17 + i * 23 + 3));
                        if (iteration == 0)
                        {
                            using var write = new FileStream(boundaryPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                            if (length != 0) write.Write(oracle);
                            write.Flush(flushToDisk: true);
                        }
                        Assert.Contains(Path.GetFileName(boundaryPath), Directory.EnumerateFiles(mount).Select(Path.GetFileName));
                        Assert.False(Directory.Exists(boundaryPath));
                        using var read = File.OpenHandle(boundaryPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                        Assert.Equal((long)length, RandomAccess.GetLength(read));
                        byte[] actual = new byte[length];
                        for (int at = 0; at < length;)
                        {
                            int count = RandomAccess.Read(read, actual.AsSpan(at), at);
                            Assert.InRange(count, 1, length - at); at += count;
                        }
                        Assert.Equal(oracle, actual);
                        // The Windows/Dokan OS boundary can zero-fill the part
                        // of the caller buffer beyond the number of bytes returned.
                        // Require the exact return count and exact returned bytes;
                        // unread bytes may be unchanged or zero, never other data.
                        byte[] eof = [0x5a, 0x5b];
                        Assert.Equal(0, RandomAccess.Read(read, eof, length));
                        Assert.True((eof[0] is 0 or 0x5a) && (eof[1] is 0 or 0x5b));
                        eof[0] = 0x5a; eof[1] = 0x5b;
                        Assert.Equal(0, RandomAccess.Read(read, eof, length + 1L));
                        Assert.True((eof[0] is 0 or 0x5a) && (eof[1] is 0 or 0x5b));
                        if (length > 0)
                        {
                            eof[0] = 0x5a; eof[1] = 0x5b;
                            Assert.Equal(1, RandomAccess.Read(read, eof, length - 1L));
                            Assert.Equal(oracle[^1], eof[0]);
                            Assert.True(eof[1] is 0 or 0x5b);
                        }
                        Console.WriteLine($"V8_RISK_NATIVE_SIZE ID=R-{i + 1:D3} BYTES={length} SHA={Convert.ToHexString(SHA256.HashData(actual))} ITERATION={iteration} EOF");
                    }
                    Assert.False(File.Exists(Path.Combine(mount, "risk-native-absent.bin")));
                    Assert.False(Directory.Exists(Path.Combine(mount, "risk-native-absent.bin")));
                }
                if (iteration == 0)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window!, "UnmountDrive"));
                    await WaitAsync("explicit detach", () => window!.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text == "解除処理を終了しました。");
                }
                else if (iteration == 1)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => window!.Close());
                    await WaitAsync("owner dialog close", () => !window!.IsVisible);
                    await WaitDetachedAsync(fixture.Stop);
                    await Dispatcher.UIThread.InvokeAsync(() => Click(main!, "MainLogout"));
                    await WaitAsync("main logout", () => !model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH");
                }
                else
                {
                    Task? signout = null;
                    await Dispatcher.UIThread.InvokeAsync(() => { signout = model!.LogoutCommand.ExecuteAsync(null); });
                    await signout!;
                    await WaitAsync("active session logout", () => !window!.IsVisible && !model!.IsLoggedIn
                        && !model.IsBusy && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH");
                }
                await WaitDetachedAsync(fixture.Stop);
                Console.WriteLine(mixed ? $"V8_MIXED_WINDOWS_NATIVE_DETACHED {iteration}" : $"V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED {iteration}");
            }
            if (auditProfile)
            {
                // Use the real MainWindow settings action after normal login,
                // signed owner mount, ordinary writes, detach and logout.
                PreviewSettingsWindow? preferences = null;
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    var action = main!.GetVisualDescendants().OfType<Button>().First(b => b.IsEffectivelyVisible
                        && b.IsEffectivelyEnabled && Equals(b.Content, "RAMプレビュー設定"));
                    new ButtonAutomationPeer(action).Invoke();
                });
                await WaitAsync("native profile settings dialog", () =>
                    (preferences = main!.OwnedWindows.OfType<PreviewSettingsWindow>().SingleOrDefault())?.IsVisible == true);
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    var boxes = preferences!.GetVisualDescendants().OfType<TextBox>().ToArray();
                    Assert.Equal(4, boxes.Length);
                    boxes[0].Text = "18"; boxes[1].Text = "64"; boxes[2].Text = "512"; boxes[3].Text = "128";
                    var save = preferences.GetVisualDescendants().OfType<Button>().Single(b => Equals(b.Content, "保存"));
                    new ButtonAutomationPeer(save).Invoke();
                });
                await WaitAsync("native numeric settings saved", () => preferences!.GetVisualDescendants().OfType<TextBlock>()
                    .Any(b => b.Text == "保存しました。次のプレビューから適用します。"));
                await Dispatcher.UIThread.InvokeAsync(() => preferences!.Close());
                AuditAppProfile(expectSaved: true);
                Console.WriteLine("V8_R272_WINDOWS_APP_PROFILE_NUMERIC_ONLY POST_LOGIN_SIGNED_MOUNT_LOGOUT NO_OTHER_APP_FILES");
            }
            Console.WriteLine(mixed ? "V8_MIXED_WINDOWS_DOKAN_G1_G2_G3" : "V8_PG_NORMAL_GUI_WINDOWS_DOKAN_STRICT");
        }
        finally
        {
            try
            {
                if (model is not null) await Dispatcher.UIThread.InvokeAsync(model.EndV8ReceiverSession);
                if (window is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                if (main is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (main.IsVisible) main.Close(); });
                // Never force-unmount an unknown drive or delete any mount contents.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await WaitDetachedAsync(cleanup.Token);
            }
            finally { uiDone.Cancel(); }
        }

        static void AuditAppProfile(bool expectSaved)
        {
            // Only the product-owned profile directories of the dedicated
            // GitHub-hosted Windows user, never a real user's profile.
            string roaming = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CistaNAS");
            string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CistaNAS");
            Assert.True(Path.IsPathFullyQualified(roaming) && Path.IsPathFullyQualified(local)
                && !roaming.Equals(local, StringComparison.OrdinalIgnoreCase));
            static string[] Files(string root)
            {
                if (!Directory.Exists(root)) return [];
                Assert.False((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0);
                Assert.False(Directory.EnumerateDirectories(root, "*", SearchOption.TopDirectoryOnly).Any(),
                    "Unexpected app-owned profile directory.");
                string[] files = Directory.GetFiles(root, "*", SearchOption.TopDirectoryOnly);
                Assert.False(files.Any(f => (File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0),
                    "Unexpected app-owned profile reparse point.");
                return files;
            }
            Assert.Equal(0, Files(roaming).Length);
            string[] localFiles = Files(local);
            if (expectSaved) Assert.Equal(1, localFiles.Length);
            Assert.True(localFiles.All(f => Path.GetFileName(f) == "preview-limits.json"),
                "Unexpected app-owned profile file.");
            if (localFiles.Length == 0) return;
            Assert.Equal(1, localFiles.Length);
            Assert.InRange(new FileInfo(localFiles[0]).Length, 1L, 1024L);
            using var document = JsonDocument.Parse(File.ReadAllText(localFiles[0]));
            var json = document.RootElement;
            string[] numbers = ["ImageFileMiB", "ImageDecodedMiB", "TextKiB", "TotalMiB"];
            Assert.All(numbers, k => Assert.True(json.TryGetProperty(k, out var v) && v.TryGetInt32(out _)));
            Assert.All(json.EnumerateObject(), p => Assert.True(numbers.Contains(p.Name, StringComparer.Ordinal)
                || p.Name == "IsValid" && p.Value.ValueKind == JsonValueKind.True));
            Assert.InRange(json.EnumerateObject().Count(), 4, 5);
            var limits = Assert.IsType<CistaNAS.Shared.Media.BufferedPreviewLimits>(
                JsonSerializer.Deserialize<CistaNAS.Shared.Media.BufferedPreviewLimits>(json.GetRawText()));
            Assert.True(limits.IsValid);
            if (expectSaved) Assert.Equal(new CistaNAS.Shared.Media.BufferedPreviewLimits(18, 64, 512, 128), limits);
        }

        // Only the isolated generated CA is trusted; standard TLS hostname
        // and certificate chain validation still apply, no system trust changes.
        SocketsHttpHandler CreateHandler()
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag
            };
            policy.CustomTrustStore.Add(ca);
            var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
            handler.SslOptions.CertificateChainPolicy = policy;
            return handler;
        }

        async Task LoginAsync()
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                main!.FindControl<TextBox>("MainUsername")!.Text = fixture.UserName;
                var password = main.FindControl<TextBox>("MainPassword")!;
                Assert.Equal('*', password.PasswordChar);
                password.Text = fixture.LoginPassword;
                Click(main, "MainLogin");
            });
            await WaitAsync("main verified native login", () => model!.IsLoggedIn && !model.IsBusy
                && model.CanManageV8OwnerVolumes
                && model.CurrentV8OwnerSession is { Client.IsVerifiedNormalWriterSession: true, Client.RequiresSignedOwnerVolumeProof: true });
            if (mixed)
                await WaitAsync("mixed V8 default and actual old V7 row", () => model!.V8CreationProfileResolved
                    && model.IsV8DefaultCreation && !model.IsV8LimitedControlPlane
                    && model.Volumes.Any(v => v.Name == "group__qa-old-v7-mixed")
                    && main!.FindControl<ListBox>("MainLegacyVolumes")!.IsEffectivelyVisible
                    && main.FindControl<ListBox>("MainLegacyVolumes")!.GetVisualDescendants().OfType<TextBlock>()
                        .Any(t => t.IsEffectivelyVisible && t.Text == "group__qa-old-v7-mixed" && t.Bounds.Width > 0 && t.Bounds.Height > 0));
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.Equal(!mixed, model!.IsV8LimitedControlPlane);
                Assert.False(model.IsV8NormalReadOnly);
                Assert.Equal(!mixed, main!.FindControl<TextBlock>("MainV8VolumeHome")!.IsVisible);
                Assert.Equal(mixed, main.FindControl<ListBox>("MainLegacyVolumes")!.IsVisible);
                if (mixed)
                {
                    Assert.True(model.IsV8DefaultCreation);
                    Assert.False(model.LegacyCreationVisible);
                    var legacyChoice = Assert.Single(main.GetVisualDescendants().OfType<CheckBox>(),
                        x => x.IsEffectivelyVisible && Equals(x.Content, "旧方式で新規作成（任意）"));
                    Assert.True(legacyChoice.IsChecked == false);
                    Console.WriteLine("V8_MIXED_WINDOWS_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT");
                }
                Click(main, "MainV8OwnerVolumes");
            });
            await WaitAsync("owner dialog", () => (window = main!.OwnedWindows.OfType<V8OwnerVolumesWindow>().SingleOrDefault())?.IsVisible == true);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.NotEqual(IntPtr.Zero, window!.TryGetPlatformHandle()!.Handle);
                Assert.Equal(main, window.Owner);
                window.FindControl<TextBox>("Deployment")!.Text = fixture.DeploymentId.ToString("D");
                window.FindControl<TextBox>("Fingerprint")!.Text = fixture.Pin.Fingerprint;
                Click(window, "Verify");
            });
            await WaitAsync("owner volume list", () => window!.FindControl<ListBox>("VolumeIds")!.ItemsSource?.Cast<object>().Contains(fixture.VolumeId) == true);
            Console.WriteLine("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS");
        }

        async Task WaitAsync(string step, Func<bool> predicate)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
            limit.CancelAfter(TimeSpan.FromSeconds(60));
            try
            {
                while (!await Dispatcher.UIThread.InvokeAsync(predicate)) await Task.Delay(25, limit.Token);
            }
            catch (OperationCanceledException) when (!fixture.Stop.IsCancellationRequested)
            {
                var status = await Dispatcher.UIThread.InvokeAsync(() => window?.FindControl<TextBlock>("Status")?.Text);
                throw new TimeoutException($"Isolated Windows GUI {step}: {status}");
            }
        }
        async Task WaitDetachedAsync(CancellationToken stop)
        {
            while (DriveInfo.GetDrives().Any(d => d.Name.StartsWith(letter + ":", StringComparison.OrdinalIgnoreCase)))
                await Task.Delay(100, stop);
        }
        static void Click(Window view, string name)
        {
            var button = view.FindControl<Button>(name)!;
            Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible);
            new ButtonAutomationPeer(button).Invoke();
        }
    }
}
