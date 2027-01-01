using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation.Peers;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.Views;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8NormalGuiWriterFactAttribute : FactAttribute
{
    public V8NormalGuiWriterFactAttribute()
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/fuse")
            || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_GUI_WRITER_TLS_PFX"))
            || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL")))
            Skip = "Requires the Linux GUI, native FUSE and isolated stock TLS writer fixture.";
    }
}

public sealed class V8PgNormalGuiWriterFactAttribute : FactAttribute
{
    public V8PgNormalGuiWriterFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_ORIGIN")))
            Skip = "Requires the isolated running PostgreSQL/SeaweedFS stock HTTPS fixture.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8NormalGuiWriterFact]
    public Task NormalHttpsWriterGuiMountsEditsUnmountsAndReopensVerifiedG4()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalHttpsWriterProgram: true, normalGui: UseNormalGuiMountAsync);

    [V8PgNormalGuiWriterFact]
    public async Task PostgreSqlNormalGuiMountCreatesSparseFileAndRemounts()
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        static string Required(string key) => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_" + key)
            ?? throw new InvalidOperationException("Missing isolated PG GUI fixture: " + key);
        var origin = new Uri(Required("ORIGIN"));
        Assert.True(origin.IsLoopback && origin.Scheme == "https");
        byte[] volumePassword = Convert.FromBase64String(Required("VOLUME_PASSWORD"));
        byte[] communicationPassword = Convert.FromBase64String(Required("COMMUNICATION_PASSWORD"));
        bool mixed = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_MIXED_SPARSE") == "1";
        bool dense = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_DENSE") == "1";
        Assert.False(dense && !mixed);
        bool riskBoundaries = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_BOUNDARIES") == "1";
        bool riskRandom = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_RANDOM") == "1";
        Assert.False(riskRandom && riskBoundaries);
        Assert.False((riskBoundaries || riskRandom) && (!mixed || dense));
        bool gib = dense && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_GIB") == "1";
        bool twoGibBoundary = gib && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_TWO_GIB_BOUNDARY") == "1";
        bool fourGibBoundary = gib && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_FOUR_GIB_BOUNDARY") == "1";
        Assert.False(twoGibBoundary && fourGibBoundary);
        long size = dense ? (fourGibBoundary ? (1L << 32) + 1 : twoGibBoundary ? (1L << 31) + 1 : (gib ? 1024L : 96L) * 1048576) : (mixed ? 17 : 1) * 1048576 + 37;
        byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
        byte[] initialSha;
        if (dense) initialSha = DenseGuiSha(size, 1);
        else
        {
            byte[] oracle = new byte[checked((int)size)];
            patch.CopyTo(oracle, 0);
            patch.CopyTo(oracle, checked((int)size) - patch.Length);
            initialSha = SHA256.HashData(oracle);
        }
        string user = Required("OWNER");
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CROSS_PEER") is not null ? 6 : fourGibBoundary ? 150 : twoGibBoundary ? 90 : gib ? 40 : dense || riskBoundaries || riskRandom || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD") is not null ? 15 : mixed ? 5 : 3));
        try
        {
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CROSS_PEER") is { } crossPeer)
            {
                var fixture = new GuiMountFixture(origin, user, Required("LOGIN_PASSWORD"), Guid.Parse(Required("DEPLOYMENT")),
                    Guid.Parse(Required("VOLUME")), new V8SlotSignerPin(user, Required("FINGERPRINT")),
                    "same-name-separate-volume.bin", volumePassword, communicationPassword, [], 0, [], 0, stop.Token);
                await ExerciseCrossVolumeNativeAsync(fixture, Guid.Parse(crossPeer), int.Parse(Required("CROSS_GENERATION")),
                    (f, exercise) => WithSeparateLinuxMountAsync(f, exercise));
                return;
            }
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD") is { } legacy)
                await ExerciseLegacyLinuxAsync(origin, user, Required("LOGIN_PASSWORD"), legacy, stop.Token);
            await UseGuiMountAsync(new(origin, user, Required("LOGIN_PASSWORD"),
                Guid.Parse(Required("DEPLOYMENT")), Guid.Parse(Required("VOLUME")),
                new V8SlotSignerPin(user, Required("FINGERPRINT")), dense ? "pg-mixed-linux-dense.bin" : mixed ? "pg-mixed-linux-sparse.bin" : "pg-native-gui-sparse.bin",
                volumePassword, communicationPassword, patch, size - patch.Length,
                initialSha, size, stop.Token), createNew: true, mixed: mixed, dense: dense, riskBoundaries: riskBoundaries, riskRandom: riskRandom);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumePassword);
            CryptographicOperations.ZeroMemory(communicationPassword);
        }
    }

    private static async Task ExerciseLegacyLinuxAsync(Uri origin, string user, string login, string password, CancellationToken ct)
    {
        static async Task<int> Exec(string command, params string[] args)
        {
            var spec = new ProcessStartInfo(command) { UseShellExecute = false };
            foreach (string arg in args) spec.ArgumentList.Add(arg);
            using var process = Process.Start(spec)!;
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            return process.ExitCode;
        }
        for (int iteration = 0; iteration < 2; iteration++)
        {
            using var http = new HttpClient { BaseAddress = origin, Timeout = TimeSpan.FromMinutes(2) };
            var api = new CistaNasApiClient(http);
            api.SetToken(await api.LoginAsync(user, login, ct));
            await using var fileSystem = await MountService.OpenE2eeFileSystemAsync(LegacyNativeVolume, api, user, password, password);
            var mount = Directory.CreateTempSubdirectory("qa-v7-risk-native-");
            await using var adapter = new E2eeFuseAdapter(fileSystem, new() { MountPoint = mount.FullName, CommitOnRelease = false });
            Task loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(TimeSpan.FromSeconds(20));
                while (await Exec("mountpoint", "-q", mount.FullName) != 0)
                {
                    if (loop.IsCompleted) { await loop; throw new IOException("V7 FUSE exited before mount."); }
                    await Task.Delay(50, limit.Token);
                }
                ExerciseLegacyNativeBoundaryFiles(mount.FullName, iteration);
            }
            finally
            {
                if (!loop.IsCompleted)
                {
                    Assert.Equal(0, await Exec("fusermount3", "-u", mount.FullName));
                    await loop.WaitAsync(TimeSpan.FromSeconds(20));
                }
                Assert.Equal(32, await Exec("mountpoint", "-q", mount.FullName));
                mount.Delete();
            }
        }
    }

    // Profile real mounted sequential reads without skipping any bytes or
    // changing the authenticated product transport. Keep the original SHA oracle.
    private static async Task<byte[]> ProfileDenseReadAsync(FileStream file, int generation, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        long total = 0, next = 16L * 1024 * 1024, previousBytes = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        long previousMs = 0;
        try
        {
            while (true)
            {
                int n = await file.ReadAsync(buffer, ct);
                if (n == 0) break;
                hash.AppendData(buffer, 0, n);
                total += n;
                if (total >= next || total == file.Length)
                {
                    long elapsed = watch.ElapsedMilliseconds;
                    Console.WriteLine($"V8_RISK_DENSE_READ_PROFILE G={generation} BYTES={total} TOTAL_MS={elapsed} DELTA_BYTES={total - previousBytes} DELTA_MS={elapsed - previousMs}");
                    previousMs = elapsed; previousBytes = total;
                    next = total + 16L * 1024 * 1024;
                }
            }
            Assert.Equal(file.Length, total);
            return hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static byte[] DenseGuiSha(long size, int generation)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] page = new byte[1048576];
        for (long offset = 0; offset < size; offset += page.Length)
        {
            int bytes = checked((int)Math.Min(page.Length, size - offset));
            for (int i = 0; i < bytes; i++)
                page[i] = (byte)((i * 29 + (offset / page.Length) * 37 + 11) & 255);
            if (generation >= 2 && offset == 0) page[12345] = 0x55;
            if (generation >= 3 && offset + bytes == size) page[Math.Min(7, bytes - 1)] = 0x77;
            hash.AppendData(page, 0, bytes);
        }
        return hash.GetHashAndReset();
    }

    private sealed record GuiMountFixture(Uri Origin, string UserName, string LoginPassword,
        Guid DeploymentId, Guid VolumeId, V8SlotSignerPin Pin, string RelativePath,
        byte[] VolumePassword, byte[] CommunicationPassword, byte[] Patch, long Offset,
        byte[] ExpectedSha, long Size, CancellationToken Stop);

    private static async Task ExerciseNativePinnedReadAsync(GuiMountFixture fixture, string local,
        Func<HttpMessageHandler> createHandler)
    {
        // Real native read handle A on the mounted volume; client B
        // uses a separate ordinary login and commits through HTTPS.
        // Prime only part of the old file, never a full RAM copy.
        await using var held = new FileStream(local, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite, 65536, FileOptions.RandomAccess);
        byte[] first = new byte[65536];
        await held.ReadExactlyAsync(first, fixture.Stop);
        byte[] expectedG1 = new byte[checked((int)fixture.Size)];
        fixture.Patch.CopyTo(expectedG1, 0);
        fixture.Patch.CopyTo(expectedG1, checked((int)fixture.Offset));
        Assert.Equal(expectedG1.AsSpan(0, first.Length).ToArray(), first);
        using var peerHttp = new HttpClient(createHandler()) { BaseAddress = fixture.Origin };
        string token = await new CistaNasApiClient(peerHttp).LoginAsync(fixture.UserName, fixture.LoginPassword, fixture.Stop);
        using var peer = new CistaNasV8SigningIdentityClient(fixture.Origin, token, createHandler());
        var identity = Assert.IsType<V8OwnSigningIdentity>(await peer.GetOwnAsync(fixture.Stop));
        var card = Assert.IsType<V8IdentityEnrollment>(identity.Enrollment).Card;
        var session = peer.BindOwnerVolumes(identity, fixture.DeploymentId, fixture.Pin);
        var volume = Assert.IsType<V8OwnOwnerVolume>(await peer.ReadOwnOwnerVolumeAsync(session, fixture.VolumeId, fixture.Stop));
        using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, fixture.VolumePassword);
        byte[] group = unlock.Borrow().ToArray();
        try
        {
            var names = Assert.IsType<V8VerifiedNamespace>(await peer.ListVerifiedOwnerNamespaceAsync(
                session, card, fixture.VolumeId, 1, group, fixture.Stop, 0, fixture.Stop));
            var entry = Assert.Single(names.Entries, e => e.RelativePath == fixture.RelativePath);
            var old = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
            Assert.Equal(1, old.ContentGeneration);
            byte[] expectedG2 = expectedG1.ToArray();
            expectedG2[12345] = 0x55;
            using var draft = await peer.PrepareNormalOwnerStreamAsync(session, volume, card, fixture.RelativePath,
                fixture.Size, fixture.RelativePath, old, names.CatalogRevision,
                fixture.VolumePassword, fixture.CommunicationPassword, fixture.Stop, fixture.Stop);
            using var input = new MemoryStream(expectedG2, writable: false);
            var current = await draft.SaveAsync(input, fixture.Stop);
            Assert.Equal(2, current.ContentGeneration);
            Assert.Equal(old.File, current.File);
            Console.WriteLine($"V8_RISK_NATIVE_PINNED_EXTERNAL_COMMIT SAVE={draft.Operation:N} G2");
            held.Position = 0;
            string oldSha = Convert.ToHexString(await SHA256.HashDataAsync(held, fixture.Stop));
            Assert.Equal(Convert.ToHexString(SHA256.HashData(expectedG1)), oldSha);
            await using var reopened = File.OpenRead(local);
            string latestSha = Convert.ToHexString(await SHA256.HashDataAsync(reopened, fixture.Stop));
            Assert.Equal(Convert.ToHexString(SHA256.HashData(expectedG2)), latestSha);
            Console.WriteLine($"V8_RISK_NATIVE_PINNED_READ G1={oldSha} NEW_G2={latestSha} BYTES={fixture.Size}");
        }
        finally { CryptographicOperations.ZeroMemory(group); }
    }

    private static async Task ExerciseCrossVolumeNativeAsync(GuiMountFixture fixture, Guid peerVolume, int generation,
        Func<GuiMountFixture, Func<string, Task>, Task> withMount)
    {
        Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        Assert.NotEqual(fixture.VolumeId, peerVolume);
        Assert.InRange(generation, 1, 2);
        static byte[] Oracle(int index, int gen)
        {
            byte[] bytes = Enumerable.Range(0, 2 * 1048576 + 1)
                .Select(i => unchecked((byte)(i * 37 + (i >> 11) * 19 + index * 43 + 7))).ToArray();
            if (gen == 2) bytes[index == 0 ? 12345 : 1048576 + 77] ^= 0xff;
            return bytes;
        }
        await withMount(fixture, first => withMount(fixture with { VolumeId = peerVolume }, async second =>
        {
            Assert.NotEqual(first, second);
            using var barrier = new Barrier(2);
            async Task Save(string mount, int index)
            {
                await Task.Run(() =>
                {
                    string path = Path.Combine(mount, fixture.RelativePath);
                    byte[] expected = Oracle(index, generation);
                    if (generation == 1) Assert.False(File.Exists(path));
                    else Assert.Equal(Oracle(index, 1), File.ReadAllBytes(path));
                    using (var writer = File.OpenHandle(path, generation == 1 ? FileMode.CreateNew : FileMode.Open,
                        FileAccess.ReadWrite, FileShare.ReadWrite))
                    {
                        Assert.True(barrier.SignalAndWait(TimeSpan.FromSeconds(30), fixture.Stop));
                        if (generation == 1) RandomAccess.Write(writer, expected, 0);
                        else
                        {
                            int offset = index == 0 ? 12345 : 1048576 + 77;
                            RandomAccess.Write(writer, expected.AsSpan(offset, 1), offset);
                        }
                        RandomAccess.FlushToDisk(writer);
                    }
                    Assert.Equal(expected, File.ReadAllBytes(path));
                    Console.WriteLine($"V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 VOLUME_INDEX={index} GENERATION={generation} SHA={Convert.ToHexString(SHA256.HashData(expected))}");
                }, fixture.Stop);
            }
            await Task.WhenAll(Save(first, 0), Save(second, 1));
        }));
        Console.WriteLine($"V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 PARALLEL_GENERATION={generation} TWO_MOUNTS_DETACHED");
    }

    private static async Task WithSeparateLinuxMountAsync(GuiMountFixture fixture, Func<string, Task> exercise)
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = fixture.Origin };
        var api = new CistaNasApiClient(http);
        string token = await api.LoginAsync(fixture.UserName, fixture.LoginPassword, fixture.Stop);
        var peer = Directory.CreateTempSubdirectory("qa-v8-concurrent-fuse-");
        File.SetUnixFileMode(peer.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using var login = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
        try
        {
            await V8LinuxPackagedReadOnlySession.RunNormalWriterAsync(peer.FullName, fixture.Origin, token,
                fixture.DeploymentId, fixture.VolumeId, fixture.Pin,
                _ => ValueTask.FromResult(fixture.VolumePassword.ToArray()),
                _ => ValueTask.FromResult(fixture.CommunicationPassword.ToArray()), login.Token,
                _ => exercise(peer.FullName), fixture.Stop);
        }
        finally { peer.Delete(recursive: false); }
    }

    private static class HostedLinuxFolderPicker
    {
        private const string ExpectedTitle = "空の非公開マウント先フォルダを選択";
        internal static async Task CancelFocusedAsync(nuint owner, CancellationToken ct)
        {
            Assert.True(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64
                && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted"
                && System.Text.RegularExpressions.Regex.IsMatch(Environment.GetEnvironmentVariable("DISPLAY") ?? "", "^:[0-9]+(\\.0)?$"));
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(20));
            nint display = XOpenDisplay(null);
            Assert.NotEqual(nint.Zero, display);
            try
            {
                nuint root = XDefaultRootWindow(display);
                nuint titleAtom = XInternAtom(display, "_NET_WM_NAME", 1);
                nuint pidAtom = XInternAtom(display, "_NET_WM_PID", 1);
                int titleMatches = 0, ownedMatches = 0, viewableMatches = 0;
                try
                {
                    while (true)
                    {
                        limit.Token.ThrowIfCancellationRequested();
                        XGetInputFocus(display, out nuint focus, out _);
                        // Xvfb runs without a window manager. A real GTK chooser
                        // can be viewable but never receive focus automatically.
                        // Enumerate only the private display's root children,
                        // with exact title and owner binding, never any desktop
                        // outside this dedicated hosted test.
                        var matching = new List<nuint>();
                        titleMatches = ownedMatches = viewableMatches = 0;
                        if (XQueryTree(display, root, out _, out _, out nint children, out uint count) != 0)
                        {
                            try
                            {
                                Assert.InRange(count, 0u, 256u);
                                for (int index = 0; index < count; index++)
                                {
                                    nuint candidate = unchecked((nuint)Marshal.ReadIntPtr(children, index * IntPtr.Size));
                                    if (candidate == owner || Title(display, candidate, titleAtom) != ExpectedTitle) continue;
                                    titleMatches++;
                                    if (!(XGetTransientForHint(display, candidate, out nuint transient) != 0 && transient == owner
                                        || WindowPid(display, candidate, pidAtom) == Environment.ProcessId)) continue;
                                    ownedMatches++;
                                    if (XGetWindowAttributes(display, candidate, out var attributes) == 0
                                        || attributes.MapState != 2) continue; // IsViewable
                                    viewableMatches++;
                                    matching.Add(candidate);
                                }
                            }
                            finally { if (children != 0) XFree(children); }
                        }
                        if (matching.Count == 1)
                        {
                            nuint dialog = matching[0];
                            // Verify the exact owned dialog is still viewable,
                            // then explicitly focus it on this private Xvfb.
                            Assert.Equal(ExpectedTitle, Title(display, dialog, titleAtom));
                            Assert.True(XGetTransientForHint(display, dialog, out nuint transient) != 0 && transient == owner
                                || WindowPid(display, dialog, pidAtom) == Environment.ProcessId);
                            Assert.True(XGetWindowAttributes(display, dialog, out var attrs) != 0 && attrs.MapState == 2);
                            XSetInputFocus(display, dialog, 2, 0); // RevertToParent, CurrentTime
                            XSync(display, 0);
                            XGetInputFocus(display, out nuint observed, out _);
                            Assert.Equal(dialog, observed);
                            uint escape = XKeysymToKeycode(display, XStringToKeysym("Escape"));
                            Assert.NotEqual(0u, escape);
                            Assert.NotEqual(0, XTestFakeKeyEvent(display, escape, 1, 0));
                            Assert.NotEqual(0, XTestFakeKeyEvent(display, escape, 0, 0));
                            XSync(display, 0);
                            Console.WriteLine($"V8_R280_LINUX_HOSTED_PICKER_DIALOG VIEWABLE=1 OWNED=1 REQUIRED_FOCUS={focus != dialog}");
                            return;
                        }
                        await Task.Delay(100, limit.Token);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new TimeoutException($"Native chooser not uniquely viewable: exact titles={titleMatches}, owned={ownedMatches}, viewable={viewableMatches}.");
                }
            }
            finally { XCloseDisplay(display); }
        }
        private static string? Title(nint display, nuint window, nuint atom)
        {
            if (atom != 0 && XGetWindowProperty(display, window, atom, 0, 256, 0, 0, out _, out int format,
                out nuint count, out _, out nint data) == 0)
            {
                try
                {
                    if (data != 0 && format == 8 && count is > 0 and <= 1024)
                    {
                        byte[] bytes = new byte[(int)count];
                        Marshal.Copy(data, bytes, 0, bytes.Length);
                        return Encoding.UTF8.GetString(bytes).TrimEnd('\0');
                    }
                }
                finally { if (data != 0) XFree(data); }
            }
            if (XFetchName(display, window, out nint text) == 0 || text == 0) return null;
            try { return Marshal.PtrToStringUTF8(text); }
            finally { XFree(text); }
        }
        private static int WindowPid(nint display, nuint window, nuint atom)
        {
            if (atom == 0 || XGetWindowProperty(display, window, atom, 0, 1, 0, 0, out _, out int format,
                out nuint count, out _, out nint data) != 0) return -1;
            try { return data != 0 && format == 32 && count == 1 ? Marshal.ReadInt32(data) : -1; }
            finally { if (data != 0) XFree(data); }
        }
        // Xlib ABI on the qualified Linux x64 hosted runner.
        [StructLayout(LayoutKind.Sequential)]
        private struct XWindowAttributes
        {
            public int X, Y, Width, Height, BorderWidth, Depth;
            public nint Visual;
            public nuint Root;
            public int Class, BitGravity, WinGravity, BackingStore;
            public nuint BackingPlanes, BackingPixel;
            public int SaveUnder;
            public nuint Colormap;
            public int MapInstalled, MapState;
            public nint AllEventMasks, YourEventMask, DoNotPropagateMask;
            public int OverrideRedirect;
            public nint Screen;
        }
        [DllImport("libX11.so.6")] private static extern int XGetWindowAttributes(nint display, nuint window, out XWindowAttributes attributes);
        [DllImport("libX11.so.6")] private static extern int XSetInputFocus(nint display, nuint focus, int revertTo, nuint time);
        [DllImport("libX11.so.6")] private static extern nint XOpenDisplay(string? display);
        [DllImport("libX11.so.6")] private static extern int XCloseDisplay(nint display);
        [DllImport("libX11.so.6")] private static extern nuint XDefaultRootWindow(nint display);
        [DllImport("libX11.so.6")] private static extern nuint XInternAtom(nint display, string name, int onlyIfExists);
        [DllImport("libX11.so.6")] private static extern int XGetInputFocus(nint display, out nuint focus, out int revertTo);
        [DllImport("libX11.so.6")] private static extern int XGetTransientForHint(nint display, nuint window, out nuint transient);
        [DllImport("libX11.so.6")] private static extern int XQueryTree(nint display, nuint window, out nuint root, out nuint parent, out nint children, out uint childCount);
        [DllImport("libX11.so.6")] private static extern int XGetWindowProperty(nint display, nuint window, nuint property, nint offset,
            nint length, int delete, nuint requestedType, out nuint actualType, out int format, out nuint count, out nuint remaining, out nint data);
        [DllImport("libX11.so.6")] private static extern int XFetchName(nint display, nuint window, out nint name);
        [DllImport("libX11.so.6")] private static extern int XFree(nint data);
        [DllImport("libX11.so.6")] private static extern nuint XStringToKeysym(string name);
        [DllImport("libX11.so.6")] private static extern byte XKeysymToKeycode(nint display, nuint keysym);
        [DllImport("libX11.so.6")] private static extern int XSync(nint display, int discard);
        [DllImport("libXtst.so.6")] private static extern int XTestFakeKeyEvent(nint display, uint keycode, int press, nuint delay);
    }

    private static Task UseNormalGuiMountAsync(NormalGuiMountCase fixture)
        => UseGuiMountAsync(new(fixture.Origin, fixture.UserName, fixture.LoginPassword,
            fixture.Identity.DeploymentId, fixture.VolumeId, fixture.Pin, fixture.RelativePath,
            fixture.VolumePassword, fixture.CommunicationPassword, fixture.Patch, fixture.Offset,
            fixture.ExpectedSha, fixture.Size, fixture.Stop), createNew: false);

    private static async Task UseGuiMountAsync(GuiMountFixture fixture, bool createNew, bool mixed = false, bool dense = false, bool riskBoundaries = false, bool riskRandom = false)
    {
        Assert.True(V8LinuxPackagedReadOnlySession.HasQualifiedPackagedWriterBridge);
        using var uiDone = new CancellationTokenSource();
        MainViewModel? model = null;
        MainWindow? main = null;
        var appReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<CistaNAS.Client.App>().UsePlatformDetect().SetupWithoutStarting();
                appReady.TrySetResult();
                Dispatcher.UIThread.MainLoop(uiDone.Token);
            }
            catch (Exception ex) { appReady.TrySetException(ex); }
        }) { IsBackground = true };
        ui.Start();
        var mount = Directory.CreateTempSubdirectory("qa-v8-gui-writer ");
        File.SetUnixFileMode(mount.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        V8OwnerVolumesWindow? window = null;
        try
        {
            await appReady.Task.WaitAsync(TimeSpan.FromSeconds(20), fixture.Stop);
            // Ordinary product MainWindow with its production HTTPS client.
            // The isolated stock server certificate is trusted by this test's
            // process CA bundle; no alternate transport or imported token.
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                model = new MainViewModel();
                main = new MainWindow { DataContext = model };
                main.Show();
                main.FindControl<TextBox>("MainServerUrl")!.Text = fixture.Origin.AbsoluteUri;
                Invoke(main, "MainConnect");
            });
            await WaitAsync("main connect", () => model!.InitializeCommand.ExecutionTask?.IsCompletedSuccessfully == true
                && model.HasUsers);
            await LoginAndOpenOwnerAsync();
            if (mixed && !dense && !riskBoundaries && !riskRandom
                && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD") is null
                && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_PINNED_READ") != "1"
                && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted")
            {
                // Hosted Xvfb only: confirm the native OS dialog and direct
                // parent/process before sending a real Esc key. No injected
                // storage provider, no real user display, no mount mutation.
                Assert.Equal(32, await MountpointAsync(mount.FullName));
                Assert.Empty(Directory.EnumerateFileSystemEntries(mount.FullName));
                string? beforeStatus = null, beforeMountStatus = null;
                nuint ownerHandle = 0;
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("LinuxMountFolder")!.Text = mount.FullName;
                    beforeStatus = window.FindControl<TextBlock>("Status")!.Text;
                    beforeMountStatus = window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text;
                    Assert.True(window.StorageProvider.CanPickFolder);
                    var handle = window.TryGetPlatformHandle();
                    Assert.NotNull(handle);
                    Assert.NotEqual(IntPtr.Zero, handle!.Handle);
                    ownerHandle = unchecked((nuint)handle.Handle.ToInt64());
                });
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Invoke(window!, "PickLinuxMountFolder"));
                    await WaitAsync("actual folder picker busy", () => !window!.FindControl<StackPanel>("Panel")!.IsEnabled);
                    await HostedLinuxFolderPicker.CancelFocusedAsync(ownerHandle, fixture.Stop);
                    await WaitAsync("actual folder picker canceled", () => window!.FindControl<StackPanel>("Panel")!.IsEnabled);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        Assert.Equal(mount.FullName, window!.FindControl<TextBox>("LinuxMountFolder")!.Text);
                        Assert.Equal(fixture.VolumeId, window.FindControl<ListBox>("VolumeIds")!.SelectedItem);
                        Assert.Equal(beforeStatus, window.FindControl<TextBlock>("Status")!.Text);
                        Assert.Equal(beforeMountStatus, window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text);
                        Assert.True(window.FindControl<Button>("PickLinuxMountFolder")!.IsEffectivelyEnabled);
                    });
                    Assert.Equal(32, await MountpointAsync(mount.FullName));
                    Assert.Empty(Directory.EnumerateFileSystemEntries(mount.FullName));
                }
                Console.WriteLine("V8_R280_LINUX_REAL_FOLDER_PICKER_CANCEL TWICE SAME_PATH NO_MOUNT RETRY_READY");
            }
            string local = Path.Combine(mount.FullName, fixture.RelativePath);
            for (int iteration = 0; iteration < 3; iteration++)
            {
                if (iteration == 2) await LoginAndOpenOwnerAsync();
                var mountWatch = System.Diagnostics.Stopwatch.StartNew();
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("LinuxMountFolder")!.Text = mount.FullName;
                    var password = window.FindControl<TextBox>("LinuxMountPassword")!;
                    var communication = window.FindControl<TextBox>("LinuxMountCommunication")!;
                    Assert.True(communication.IsVisible);
                    Assert.Equal('*', password.PasswordChar);
                    Assert.Equal('*', communication.PasswordChar);
                    password.Text = Encoding.UTF8.GetString(fixture.VolumePassword);
                    communication.Text = Encoding.UTF8.GetString(fixture.CommunicationPassword);
                    Assert.Equal("読み書きでマウント", window.FindControl<Button>("MountLinux")!.Content);
                    Click(window, "MountLinux");
                    Assert.True(string.IsNullOrEmpty(password.Text));
                    Assert.True(string.IsNullOrEmpty(communication.Text));
                });
                await WaitAsync($"native writable attach {iteration}", () => window.FindControl<TextBlock>("Status")!.Text == "読み書きでマウントしました。");
                Assert.Equal(0, await MountpointAsync(mount.FullName));
                if (dense) Console.WriteLine($"V8_RISK_DENSE_WRITE_PROFILE G={iteration + 1} MOUNT_MS={mountWatch.ElapsedMilliseconds}");
                if (iteration == 0)
                {
                    using var file = File.OpenHandle(local, createNew ? FileMode.CreateNew : FileMode.Open,
                        FileAccess.ReadWrite, FileShare.ReadWrite);
                    if (dense)
                    {
                        byte[] page = new byte[1048576];
                        var writeWatch = System.Diagnostics.Stopwatch.StartNew();
                        long previousMs = 0, previousBytes = 0;
                        // A genuine mounted file, each full page generated independently; no full-file RAM buffer.
                        for (long offset = 0; offset < fixture.Size; offset += page.Length)
                        {
                            fixture.Stop.ThrowIfCancellationRequested();
                            int count = checked((int)Math.Min(page.Length, fixture.Size - offset));
                            for (int i = 0; i < count; i++)
                                page[i] = (byte)((i * 29 + (offset / page.Length) * 37 + 11) & 255);
                            RandomAccess.Write(file, page.AsSpan(0, count), offset);
                            long written = offset + count;
                            if (written - previousBytes >= 16L * 1024 * 1024 || written == fixture.Size)
                            {
                                long elapsed = writeWatch.ElapsedMilliseconds;
                                Console.WriteLine($"V8_RISK_DENSE_WRITE_PROFILE G=1 BYTES={written} TOTAL_MS={elapsed} DELTA_BYTES={written - previousBytes} DELTA_MS={elapsed - previousMs}");
                                previousMs = elapsed; previousBytes = written;
                            }
                        }
                        CryptographicOperations.ZeroMemory(page);
                        Console.WriteLine($"V8_DENSE_NATIVE_WRITE PAGES={(fixture.Size + page.Length - 1) / page.Length} PAGE_BYTES=1048576");
                    }
                    else
                    {
                        RandomAccess.Write(file, fixture.Patch, fixture.Offset);
                        if (createNew) RandomAccess.Write(file, fixture.Patch, 0);
                    }
                    var flushWatch = System.Diagnostics.Stopwatch.StartNew();
                    RandomAccess.FlushToDisk(file);
                    if (dense) Console.WriteLine($"V8_RISK_DENSE_WRITE_PROFILE G=1 FSYNC_MS={flushWatch.ElapsedMilliseconds}");
                }
                else if (mixed && !dense && iteration == 1
                    && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_PINNED_READ") == "1")
                {
                    await ExerciseNativePinnedReadAsync(fixture, local,
                        () => new HttpClientHandler { AllowAutoRedirect = false });
                }
                else if (mixed)
                {
                    using var file = File.OpenHandle(local, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    var editWatch = System.Diagnostics.Stopwatch.StartNew();
                    RandomAccess.Write(file, new byte[] { iteration == 1 ? (byte)0x55 : (byte)0x77 },
                        iteration == 1 ? 12345 : dense ? Math.Min(fixture.Size - 1, ((fixture.Size - 1) / 1048576) * 1048576 + 7) : 16 * 1048576 + 7);
                    long writeMs = editWatch.ElapsedMilliseconds;
                    RandomAccess.FlushToDisk(file);
                    if (dense) Console.WriteLine($"V8_RISK_DENSE_WRITE_PROFILE G={iteration + 1} EDIT_ONE_BYTE_MS={writeMs} FSYNC_MS={editWatch.ElapsedMilliseconds - writeMs}");
                }
                await using (var file = File.OpenRead(local))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    byte[] sha = dense ? await ProfileDenseReadAsync(file, iteration + 1, fixture.Stop)
                        : await SHA256.HashDataAsync(file, fixture.Stop);
                    byte[] expected = fixture.ExpectedSha;
                    if (dense) expected = DenseGuiSha(fixture.Size, iteration + 1);
                    else if (mixed)
                    {
                        byte[] oracle = new byte[checked((int)fixture.Size)];
                        fixture.Patch.CopyTo(oracle, 0);
                        fixture.Patch.CopyTo(oracle, checked((int)fixture.Offset));
                        if (iteration >= 1) oracle[12345] = 0x55;
                        if (iteration >= 2) oracle[16 * 1048576 + 7] = 0x77;
                        expected = SHA256.HashData(oracle);
                    }
                    Assert.Equal(expected, sha);
                    string marker = dense ? $"V8_DENSE_LINUX_NATIVE_G{iteration + 1}_SHA" : mixed ? $"V8_MIXED_LINUX_NATIVE_G{iteration + 1}_SHA"
                        : createNew ? "V8_PG_NORMAL_GUI_NATIVE_G1_SHA" : "V8_NORMAL_GUI_NATIVE_G4_SHA";
                    Console.WriteLine($"{marker} {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}");
                }
                if (riskRandom && NativeFolderCreateRaceRequested)
                    await ExerciseNativeFolderCreateRaceAsync(mount.FullName, iteration, (exercise, _) => WithSeparateLinuxMountAsync(fixture, exercise));
                else if (riskRandom && NativeDeleteSaveRiskRequested)
                    await ExerciseNativeDeleteSaveRiskAsync(mount.FullName, iteration, (exercise, _) => WithSeparateLinuxMountAsync(fixture, exercise));
                else if (riskRandom && NativeMoveSaveRiskRequested)
                    await ExerciseNativeMoveSaveRiskAsync(mount.FullName, iteration, (exercise, _) => WithSeparateLinuxMountAsync(fixture, exercise));
                else if (riskRandom && NativeConcurrentRiskRequested)
                    await ExerciseNativeConcurrentRisksAsync(mount.FullName, iteration, (exercise, _) => WithSeparateLinuxMountAsync(fixture, exercise));
                else if (riskRandom) ExerciseNativeRandomRisks(mount.FullName, iteration);
                if (riskBoundaries)
                {
                    int[] lengths = [0, 1, 1048575, 1048576, 1048577, 2097151, 2097152, 2097153];
                    for (int i = 0; i < lengths.Length; i++)
                    {
                        int length = lengths[i];
                        string path = Path.Combine(mount.FullName, $"risk-native-{i + 1:D3}.bin");
                        byte[] oracle = new byte[length];
                        for (int n = 0; n < length; n++)
                            oracle[n] = unchecked((byte)(n * 53 + (n >> 10) * 17 + i * 23 + 3));
                        if (iteration == 0)
                        {
                            using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                            if (length != 0) RandomAccess.Write(write, oracle, 0);
                            RandomAccess.FlushToDisk(write);
                        }
                        Assert.Contains(Path.GetFileName(path), Directory.EnumerateFiles(mount.FullName).Select(Path.GetFileName));
                        Assert.False(Directory.Exists(path));
                        using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        Assert.Equal((long)length, RandomAccess.GetLength(read));
                        byte[] actual = new byte[length];
                        for (int at = 0; at < length;)
                        {
                            int count = RandomAccess.Read(read, actual.AsSpan(at), at);
                            Assert.InRange(count, 1, length - at); at += count;
                        }
                        Assert.Equal(oracle, actual);
                        byte[] eof = [0x5a, 0x5b];
                        Assert.Equal(0, RandomAccess.Read(read, eof, length));
                        Assert.Equal(new byte[] { 0x5a, 0x5b }, eof);
                        Assert.Equal(0, RandomAccess.Read(read, eof, length + 1L));
                        Assert.Equal(new byte[] { 0x5a, 0x5b }, eof);
                        if (length > 0)
                        {
                            Assert.Equal(1, RandomAccess.Read(read, eof, length - 1L));
                            Assert.Equal(oracle[^1], eof[0]);
                            Assert.Equal((byte)0x5b, eof[1]);
                        }
                        Console.WriteLine($"V8_RISK_NATIVE_SIZE ID=R-{i + 1:D3} BYTES={length} SHA={Convert.ToHexString(SHA256.HashData(actual))} ITERATION={iteration} EOF");
                    }
                    Assert.False(File.Exists(Path.Combine(mount.FullName, "risk-native-absent.bin")));
                    Assert.False(Directory.Exists(Path.Combine(mount.FullName, "risk-native-absent.bin")));
                }
                if (iteration == 0)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountLinux"));
                    await WaitAsync("explicit detach", () => window.FindControl<TextBlock>("Status")!.Text == "読み書きマウントを解除しました。"
                        && window.FindControl<Button>("MountLinux")!.IsEffectivelyEnabled);
                }
                else if (iteration == 1)
                {
                    // The owned modal closes by the actual user action.
                    // Then the main window's real logout button is accessible.
                    await Dispatcher.UIThread.InvokeAsync(() => window.Close());
                    await WaitAsync("owner dialog close", () => !window.IsVisible);
                    while (await MountpointAsync(mount.FullName) != 32) await Task.Delay(25, fixture.Stop);
                    await Dispatcher.UIThread.InvokeAsync(() => Invoke(main!, "MainLogout"));
                    await WaitAsync("main logout", () => !model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH");
                }
                else
                {
                    // Exercise real session teardown while the native mount is
                    // active as well. The modal intentionally prevents a user
                    // clicking the main logout button, so use the same actual
                    // logout command for the session-cancellation boundary.
                    Task? signout = null;
                    await Dispatcher.UIThread.InvokeAsync(() => { signout = model!.LogoutCommand.ExecuteAsync(null); });
                    await signout!;
                    await WaitAsync("active session logout closes dialog", () => !window!.IsVisible && !model!.IsLoggedIn
                        && !model.IsBusy && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH");
                }
                while (await MountpointAsync(mount.FullName) != 32) await Task.Delay(25, fixture.Stop);
                Console.WriteLine($"{(dense ? "V8_DENSE_LINUX_NATIVE_DETACHED" : mixed ? "V8_MIXED_LINUX_NATIVE_DETACHED" : createNew ? "V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED" : "V8_NORMAL_GUI_NATIVE_G4_DETACHED")} {iteration}");
            }
            if (mixed) Console.WriteLine("V8_MIXED_LINUX_FUSE_G1_G2_G3");
        }
        finally
        {
            try
            {
                if (model is not null) await Dispatcher.UIThread.InvokeAsync(model.EndV8ReceiverSession);
                if (window is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                if (main is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (main.IsVisible) main.Close(); });
                // Only remove this independently generated empty mount point,
                // never recursively walk the mounted drive.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                while (await MountpointAsync(mount.FullName) != 32)
                    await Task.Delay(50, cleanup.Token);
                mount.Delete(recursive: false);
            }
            finally { uiDone.Cancel(); }
        }

        async Task LoginAndOpenOwnerAsync()
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                main!.FindControl<TextBox>("MainUsername")!.Text = fixture.UserName;
                var password = main.FindControl<TextBox>("MainPassword")!;
                Assert.Equal('*', password.PasswordChar);
                password.Text = fixture.LoginPassword;
                Invoke(main, "MainLogin");
            });
            await WaitAsync("main verified login", () => model!.IsLoggedIn && !model.IsBusy && model.CanManageV8OwnerVolumes
                && model.CurrentV8OwnerSession is { Client.IsVerifiedNormalWriterSession: true, LinuxMount.IsWritable: true });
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
                    var choice = Assert.Single(main.GetVisualDescendants().OfType<CheckBox>(),
                        x => x.IsEffectivelyVisible && Equals(x.Content, "旧方式で新規作成（任意）"));
                    Assert.True(choice.IsChecked == false);
                    Console.WriteLine("V8_MIXED_LINUX_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT");
                }
                Invoke(main!, "MainV8OwnerVolumes");
            });
            await WaitAsync("main opens actual owner dialog", () => (window = main!.OwnedWindows.OfType<V8OwnerVolumesWindow>().SingleOrDefault())?.IsVisible == true);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.NotEqual(IntPtr.Zero, window!.TryGetPlatformHandle()!.Handle);
                Assert.Equal(main, window.Owner);
                window.FindControl<TextBox>("Deployment")!.Text = fixture.DeploymentId.ToString("D");
                window.FindControl<TextBox>("Fingerprint")!.Text = fixture.Pin.Fingerprint;
                Click(window, "Verify");
            });
            Console.WriteLine("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS");
            await WaitAsync("owner volume list", () => window.FindControl<ListBox>("VolumeIds")!.ItemsSource?.Cast<object>()
                .Contains(fixture.VolumeId) == true);
        }

        async Task WaitAsync(string step, Func<bool> predicate)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
            limit.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                while (!await Dispatcher.UIThread.InvokeAsync(predicate))
                {
                    string? mountStatus = await Dispatcher.UIThread.InvokeAsync(() =>
                        window?.FindControl<TextBlock>("Status")?.Text);
                    if (mountStatus?.StartsWith("マウントまたは解除を確認できません。", StringComparison.Ordinal) == true)
                        throw new IOException($"GUI {step} failed: {mountStatus}");
                    await Task.Delay(25, limit.Token);
                }
            }
            catch (OperationCanceledException) when (!fixture.Stop.IsCancellationRequested)
            {
                // Only the generated fixture's public UI status, never password text.
                string? status = await Dispatcher.UIThread.InvokeAsync(() => window?.FindControl<TextBlock>("Status")?.Text);
                throw new TimeoutException($"GUI {step} did not complete: {status}");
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
            button.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        }
        static async Task<int> MountpointAsync(string path)
        {
            var start = new ProcessStartInfo("mountpoint") { UseShellExecute = false };
            start.ArgumentList.Add("-q"); start.ArgumentList.Add(path);
            using var process = Process.Start(start)!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await process.WaitForExitAsync(timeout.Token);
            return process.ExitCode;
        }
    }
}
