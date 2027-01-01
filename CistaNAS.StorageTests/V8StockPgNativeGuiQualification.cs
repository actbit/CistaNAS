#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
using System.Diagnostics;
using System.Text.Json;
using System.Security.Cryptography;
using System.Xml.Linq;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>Runs the actual product desktop GUI and native mount against the disposable stock PG writer.</summary>
internal static class V8StockPgNativeGuiQualification
{
    internal const string FileName = "pg-native-gui-sparse.bin";
    internal const string MixedFileName = "pg-mixed-windows-sparse.bin";
    internal const string MixedLinuxFileName = "pg-mixed-linux-sparse.bin";
    internal const string DenseLinuxFileName = "pg-mixed-linux-dense.bin";
    internal static bool LegacyNativeRequested => (MixedWindowsRequested || MixedLinuxRequested)
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_NATIVE_V7_BOUNDARIES") == "1";
    internal static string LegacyNativeName(int i) => $"v7-native-risk-{i + 1:D3}.bin";
    internal static bool NativeBoundaryRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_BOUNDARIES") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_BOUNDARIES") == "1");
    internal static readonly int[] NativeBoundaryLengths = [0, 1, 1048575, 1048576, 1048577, 2097151, 2097152, 2097153];
    internal static string NativeBoundaryName(int i) => $"risk-native-{i + 1:D3}.bin";
    internal static byte[] NativeBoundaryOracle(int i) => Enumerable.Range(0, NativeBoundaryLengths[i])
        .Select(n => unchecked((byte)(n * 53 + (n >> 10) * 17 + i * 23 + 3))).ToArray();
    internal static bool NativeTruncateRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_TRUNCATE") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_TRUNCATE") == "1");
    internal static bool NativeNoopOverflowRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_NOOP_OVERFLOW") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_NOOP_OVERFLOW") == "1");
    internal static bool NativeHandlesRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_HANDLES") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_HANDLES") == "1");
    internal static bool NativeOpenMoveRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_OPEN_MOVE") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_OPEN_MOVE") == "1");
    internal static bool NativeFolderCreateRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_FOLDER_CREATE") == "1")
        || (MixedWindowsRequested && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_FOLDER_CREATE") == "1");
    internal static bool NativeDeleteSaveRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_DELETE_SAVE") == "1")
        || (MixedWindowsRequested && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_DELETE_SAVE") == "1");
    internal static bool NativeMoveSaveRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_MOVE_SAVE") == "1")
        || (MixedWindowsRequested && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_MOVE_SAVE") == "1");
    internal static bool NativeConcurrentRequested => (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_CONFLICT") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_CONFLICT") == "1");
    internal static bool NativeRandomRequested => NativeFolderCreateRequested || NativeDeleteSaveRequested || NativeMoveSaveRequested || NativeConcurrentRequested || NativeOpenMoveRequested || NativeNoopOverflowRequested || NativeHandlesRequested || NativeTruncateRequested || (MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_RANDOM") == "1")
        || (MixedWindowsRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_RANDOM") == "1");
    internal static int[] NativeRandomIds => NativeFolderCreateRequested ? [76] : NativeDeleteSaveRequested ? [75] : NativeMoveSaveRequested ? [74] : NativeConcurrentRequested ? [68, 69] : NativeOpenMoveRequested ? [41, 42] : NativeNoopOverflowRequested ? [38, 40] : NativeHandlesRequested ? [28, 35, 36, 37] : NativeTruncateRequested ? [30, 31, 32, 33, 34] : [21, 22, 23, 24, 25, 26, 27, 29];
    internal static string NativeRandomName(int id) => id == 76 ? "risk-parent-076-moved/risk-random-076.bin" : id == 74 ? "risk-random-074-moved.bin" : id == 41 ? "risk-random-041-moved.bin" : $"risk-random-{id:D3}.bin";
    internal static byte[] NativeRandomOracle(int id, int generation)
    {
        const int page = 1048576;
        if (id == 28)
        {
            if (generation == 1) return [];
            byte[] result = new byte[generation == 2 ? page + 1 : page + 2];
            for (int i = 0; i < page + 1; i++) result[i] = unchecked((byte)(i * 17 + (i >> 10) * 7 + 19));
            if (generation == 3) result[^1] = 0x6b;
            return result;
        }
        if (id is >= 35 and <= 37 or 41 or 42 or 68 or 69 or 74 or 75 or 76 or 175)
        {
            byte[] result = new byte[2 * page + 1];
            for (int i = 0; i < result.Length; i++)
            {
                byte b = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
                result[i] = (generation >= 2 && i == 12345) || (generation == 3 && i == page + 77)
                    ? (byte)(b ^ 0xff) : b;
            }
            return result;
        }
        if (id is >= 30 and <= 34)
        {
            int original = id == 30 ? page - 1 : 2 * page;
            int resultLength = generation == 3 ? id switch { 30 => page + 1, 31 => page - 1,
                32 => page, 33 => 2 * page + 1, 34 => 0, _ => throw new InvalidOperationException() } : original;
            int retained = generation == 3 && id == 33 ? 1 : Math.Min(original, resultLength);
            byte[] result = new byte[resultLength];
            for (int i = 0; i < retained; i++)
            {
                byte b = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
                result[i] = generation >= 2 && i == 12345 ? (byte)(b ^ 0xff) : b;
            }
            return result;
        }
        int length = id == 25 ? 10 * page + 37 : 2 * page + 1;
        int finalLength = generation == 3 ? id switch { 27 => length + 1, 29 => length + page + 4096, _ => length } : length;
        byte[] expected = new byte[finalLength];
        for (int i = 0; i < length; i++)
            expected[i] = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
        if (generation >= 2) expected[12345] ^= 0xff;
        if (generation == 3)
        {
            switch (id)
            {
                case 21: expected[page] ^= 0xff; break;
                case 22: expected[page - 1] ^= 0xff; expected[page] ^= 0xff; break;
                case 23: expected[length - 1] ^= 0xff; break;
                case 24: expected[0] ^= 0xff; break;
                case 25:
                    for (int i = 5 * page + 777; i < 5 * page + 777 + 4096; i++) expected[i] ^= 0xff;
                    break;
                case 26 or 38 or 40: break;
                case 27: expected[length] = 28; break;
                case 29:
                    for (int i = 0; i < 4096; i++) expected[length + page + i] = unchecked((byte)(i * 31 + 30));
                    break;
                default: throw new InvalidOperationException();
            }
        }
        return expected;
    }
    internal static int[] NativeRandomChangedOrdinals(int id) => id switch
    {
        21 => [1], 22 => [0, 1], 23 => [2], 24 => [0], 25 => [5],
        26 => [], 27 => [2], 29 => [2, 3], 30 => [0, 1], 31 => [0], 32 => [], 33 => [0, 1, 2], 34 => [0], 28 or 35 or 36 or 37 or 41 or 42 or 68 or 69 or 74 or 75 or 76 => [1], 38 or 40 => [], _ => throw new InvalidOperationException()
    };
    internal static bool TwoGibBoundaryRequested => GigabyteLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_TWO_GIB_BOUNDARY") == "1";
    internal static bool FourGibBoundaryRequested => GigabyteLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_FOUR_GIB_BOUNDARY") == "1";
    internal static long DenseLength => FourGibBoundaryRequested ? (1L << 32) + 1
        : TwoGibBoundaryRequested ? (1L << 31) + 1 : (GigabyteLinuxRequested ? 1024L : 96L) * 1048576;
    internal static int DensePageCount => checked((int)((DenseLength + 1048575) / 1048576));
    internal static int DenseCandidateLimit => FourGibBoundaryRequested ? 8192 : TwoGibBoundaryRequested ? 4096 : GigabyteLinuxRequested ? 2048 : 128;
    internal static bool GigabyteLinuxRequested => DenseLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_GIB") == "1";
    internal static bool DenseLinuxRequested => MixedLinuxRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_DENSE") == "1";
    internal static void FillDensePage(byte[] page, int ordinal, int generation)
    {
        Assert.Equal(1048576, page.Length);
        for (int i = 0; i < page.Length; i++)
            page[i] = (byte)((29L * i + 37L * ordinal + 11) % 256);
        if (ordinal == 0 && generation >= 2) page[12345] = 0x55;
        if (ordinal == DensePageCount - 1 && generation >= 3) page[Math.Min(7, DensePageBytes(ordinal) - 1)] = 0x77;
    }
    internal static int DensePageBytes(int ordinal) => checked((int)Math.Min(1048576, DenseLength - (long)ordinal * 1048576));
    internal static string DenseSha(int generation)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] page = new byte[1048576];
        for (int i = 0; i < DensePageCount; i++) { FillDensePage(page, i, generation); hash.AppendData(page, 0, DensePageBytes(i)); }
        return Convert.ToHexString(hash.GetHashAndReset());
    }
    internal static bool MixedLinuxRequested => OperatingSystem.IsLinux()
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_MIXED") == "1";
    internal const string MixedWindowsFinalSha = "C25D5EA444B5192BEEBACCC7F4E8CB485A86572DD8D68A42353EA2F9B16C9851";
    internal static bool MixedWindowsRequested => OperatingSystem.IsWindows()
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_MIXED") == "1";
    internal static byte[] MixedWindowsOracle(int generation)
    {
        Assert.InRange(generation, 1, 3);
        byte[] bytes = new byte[17 * 1048576 + 37];
        byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
        patch.CopyTo(bytes, 0);
        patch.CopyTo(bytes, bytes.Length - patch.Length);
        if (generation >= 2) bytes[12345] = 0x55;
        if (generation >= 3) bytes[16 * 1048576 + 7] = 0x77;
        return bytes;
    }
    internal static byte[] Oracle()
    {
        byte[] bytes = new byte[1048576 + 37];
        byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
        patch.CopyTo(bytes, 0);
        patch.CopyTo(bytes, bytes.Length - patch.Length);
        return bytes;
    }

    internal static async Task RunAsync(string project, Uri origin, string caPath, Guid deployment,
        Guid volume, V8SlotSignerPin pin, string loginPassword, byte[] communicationPassword,
        byte[] volumePassword, CancellationToken ct, bool mixedWindows = false, bool mixedLinux = false, bool dense = false, string? legacyPassword = null, Guid? crossPeer = null, int crossGeneration = 0)
    {
        bool windows = OperatingSystem.IsWindows();
        Assert.True(!mixedWindows || MixedWindowsRequested);
        Assert.True(!mixedLinux || MixedLinuxRequested);
        Assert.False(mixedLinux && mixedWindows);
        Assert.False(dense && (!mixedLinux || !DenseLinuxRequested));
        bool mixed = mixedWindows || mixedLinux;
        string platform = windows ? "WINDOWS" : "LINUX";
        Assert.True((windows || OperatingSystem.IsLinux()) && origin.IsLoopback && origin.Scheme == "https");
        Assert.True(File.Exists(project) && File.Exists(caPath) && (windows || File.Exists("/dev/fuse")));
        string results = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")
            ?? throw new InvalidOperationException("Missing isolated GUI results directory."));
        Directory.CreateDirectory(results);
        string reportName = crossPeer.HasValue ? $"pg-cross-volume-g{crossGeneration}-native.trx" : dense ? "pg-mixed-linux-dense-native-gui.trx" : mixedWindows ? "pg-mixed-windows-native-gui.trx" : mixedLinux ? "pg-mixed-linux-native-gui.trx" : "pg-stock-native-gui.trx";
        string report = Path.Combine(results, reportName);
        Assert.False(File.Exists(report));
        var start = new ProcessStartInfo(windows ? "dotnet" : "xvfb-run")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(project)!
        };
        if (!windows) { start.ArgumentList.Add("-a"); start.ArgumentList.Add("dotnet"); }
        string method = windows ? "PostgreSqlNormalWindowsGuiMountCreatesSparseFileAndRemounts" : "PostgreSqlNormalGuiMountCreatesSparseFileAndRemounts";
        string configuration = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CONFIGURATION") ?? "Release";
        Assert.Contains(configuration, new[] { "Debug", "Release" });
        foreach (string arg in new[] { "test", project, "--no-build", "-c", configuration,
            "--filter", "FullyQualifiedName=CistaNAS.Tests.V8NamedSequentialOwnerReopenHttpsTests." + method,
            "--logger", "console;verbosity=normal", "--logger", "trx;LogFileName=" + reportName,
            "--results-directory", results })
            start.ArgumentList.Add(arg);
        // Only this generated fixture CA is trusted in the child process; product TLS validation remains intact.
        if (windows) start.Environment["CISTANAS_QA_PG_GUI_CA"] = caPath;
        else start.Environment["SSL_CERT_FILE"] = caPath;
        start.Environment["CISTANAS_QA_V8_FUSE_DIAGNOSTICS"] = "1";
        foreach (string key in start.Environment.Keys.Where(k => k.StartsWith("CISTANAS_QA_PAIRED_", StringComparison.Ordinal)
            || k.StartsWith("AWS_", StringComparison.Ordinal)).ToArray())
            start.Environment.Remove(key);
        void Set(string suffix, string value) => start.Environment["CISTANAS_QA_PG_GUI_" + suffix] = value;
        if (dense) Set("DENSE", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_DENSE");
        if (dense && GigabyteLinuxRequested) Set("GIB", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_GIB");
        Assert.False(TwoGibBoundaryRequested && FourGibBoundaryRequested);
        if (dense && FourGibBoundaryRequested) Set("FOUR_GIB_BOUNDARY", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_FOUR_GIB_BOUNDARY");
        if (dense && TwoGibBoundaryRequested) Set("TWO_GIB_BOUNDARY", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_TWO_GIB_BOUNDARY");
        if (mixed && !dense && (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_RISK_PINNED_READ") == "1"
            || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_PINNED_READ") == "1"))
            Set("RISK_PINNED_READ", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_PINNED_READ");
        if (mixed && !dense && NativeBoundaryRequested) Set("RISK_BOUNDARIES", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_BOUNDARIES");
        if (mixed && !dense && NativeRandomRequested) Set("RISK_RANDOM", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_RANDOM");
        if (mixed && !dense && NativeConcurrentRequested) Set("RISK_CONFLICT", "1");
        if (mixed && !dense && NativeMoveSaveRequested) Set("RISK_MOVE_SAVE", "1");
        if (mixed && !dense && NativeDeleteSaveRequested) Set("RISK_DELETE_SAVE", "1");
        if (mixed && !dense && NativeFolderCreateRequested) Set("RISK_FOLDER_CREATE", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_CONFLICT");
        if (mixed && !dense && NativeOpenMoveRequested) Set("RISK_OPEN_MOVE", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_OPEN_MOVE");
        if (mixed && !dense && NativeNoopOverflowRequested) Set("RISK_NOOP_OVERFLOW", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_NOOP_OVERFLOW");
        if (mixed && !dense && NativeHandlesRequested) Set("RISK_HANDLES", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_HANDLES");
        if (mixed && !dense && NativeTruncateRequested) Set("RISK_TRUNCATE", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_RISK_TRUNCATE");
        if (mixed) Set("MIXED_SPARSE", "1");
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_MIXED_SPARSE");
        if (mixed && !dense && LegacyNativeRequested)
            Set("LEGACY_NATIVE_PASSWORD", legacyPassword ?? throw new InvalidOperationException("Missing isolated legacy volume password."));
        else start.Environment.Remove("CISTANAS_QA_PG_GUI_LEGACY_NATIVE_PASSWORD");
        if (crossPeer.HasValue)
        {
            Assert.NotEqual(volume, crossPeer.Value);
            Assert.InRange(crossGeneration, 1, 2);
            Set("CROSS_PEER", crossPeer.Value.ToString("D"));
            Set("CROSS_GENERATION", crossGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        else
        {
            start.Environment.Remove("CISTANAS_QA_PG_GUI_CROSS_PEER");
            start.Environment.Remove("CISTANAS_QA_PG_GUI_CROSS_GENERATION");
        }
        Set("ORIGIN", origin.AbsoluteUri);
        Set("DEPLOYMENT", deployment.ToString("D"));
        Set("VOLUME", volume.ToString("D"));
        Set("OWNER", pin.UserId);
        Set("FINGERPRINT", pin.Fingerprint);
        Set("LOGIN_PASSWORD", loginPassword);
        Set("COMMUNICATION_PASSWORD", Convert.ToBase64String(communicationPassword));
        Set("VOLUME_PASSWORD", Convert.ToBase64String(volumePassword));
        string? auditTemp = null;
        if (mixedWindows && !crossPeer.HasValue && !NativeRandomRequested && !NativeBoundaryRequested && !LegacyNativeRequested)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            auditTemp = Directory.CreateTempSubdirectory("qa-cistanas-r272-windows-").FullName;
            start.Environment["TEMP"] = auditTemp; start.Environment["TMP"] = auditTemp;
            Set("R272_PROFILE_AUDIT", "1");
            Set("R272_TEMP_ROOT", auditTemp);
        }
        else
        {
            start.Environment.Remove("CISTANAS_QA_PG_GUI_R272_PROFILE_AUDIT");
            start.Environment.Remove("CISTANAS_QA_PG_GUI_R272_TEMP_ROOT");
        }
        using var child = Process.Start(start) ?? throw new IOException("Native GUI fixture could not start.");
        var stdout = child.StandardOutput.ReadToEndAsync(ct);
        var stderr = child.StandardError.ReadToEndAsync(ct);
        try
        {
            await child.WaitForExitAsync(ct);
            await Task.WhenAll(stdout, stderr);
            Assert.True(child.ExitCode == 0, $"Isolated native GUI test exited {child.ExitCode}; inspect its TRX.");
            Assert.True(File.Exists(report));
            var document = XDocument.Load(report);
            var result = Assert.Single(document.Descendants().Where(e => e.Name.LocalName == "UnitTestResult"));
            Assert.Equal("Passed", (string?)result.Attribute("outcome"));
            Assert.EndsWith("." + method, (string?)result.Attribute("testName"));
            string evidence = await File.ReadAllTextAsync(report, ct);
            if (crossPeer.HasValue)
            {
                for (int index = 0; index < 2; index++)
                {
                    byte[] expected = V8MixedStockProtocolQualification.CrossVolumeOracle(index, crossGeneration);
                    Assert.Contains($"V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 VOLUME_INDEX={index} GENERATION={crossGeneration} SHA={Convert.ToHexString(SHA256.HashData(expected))}", evidence, StringComparison.Ordinal);
                }
                Assert.Contains($"V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 PARALLEL_GENERATION={crossGeneration} TWO_MOUNTS_DETACHED", evidence, StringComparison.Ordinal);
                Console.WriteLine($"V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 PLATFORM={platform} PARALLEL_GENERATION={crossGeneration} TWO_MOUNTS_DETACHED");
                return;
            }
            string sha = dense ? DenseSha(3) : Convert.ToHexString(SHA256.HashData(mixed ? MixedWindowsOracle(3) : Oracle()));
            if (mixed && !dense) Assert.Equal(MixedWindowsFinalSha, sha);
            for (int i = 0; i < 3; i++)
            {
                if (dense)
                {
                    Assert.Contains($"V8_DENSE_LINUX_NATIVE_G{i + 1}_SHA {DenseSha(i + 1)} ITERATION={i} BYTES={DenseLength}", evidence, StringComparison.Ordinal);
                    Assert.Contains($"V8_DENSE_LINUX_NATIVE_DETACHED {i}", evidence, StringComparison.Ordinal);
                }
                else if (mixed)
                {
                    var expected = MixedWindowsOracle(i + 1);
                    Assert.Contains($"V8_MIXED_{platform}_NATIVE_G{i + 1}_SHA {Convert.ToHexString(SHA256.HashData(expected))} ITERATION={i} BYTES={expected.Length}", evidence, StringComparison.Ordinal);
                    Assert.Contains($"V8_MIXED_{platform}_NATIVE_DETACHED {i}", evidence, StringComparison.Ordinal);
                }
                else
                {
                    Assert.Contains($"V8_PG_NORMAL_GUI_NATIVE_G1_SHA {sha} ITERATION={i} BYTES={Oracle().Length}", evidence, StringComparison.Ordinal);
                    Assert.Contains($"V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED {i}", evidence, StringComparison.Ordinal);
                }
            }
            if (mixed && !dense && LegacyNativeRequested)
                for (int i = 0; i < NativeBoundaryLengths.Length; i++)
                    for (int iteration = 0; iteration < 2; iteration++)
                        Assert.Contains($"V7_RISK_NATIVE_SIZE ID=R-{i + 1:D3} BYTES={NativeBoundaryLengths[i]} SHA={Convert.ToHexString(SHA256.HashData(NativeBoundaryOracle(i)))} ITERATION={iteration} EOF", evidence, StringComparison.Ordinal);
            if (mixed && !dense && NativeBoundaryRequested)
                for (int i = 0; i < NativeBoundaryLengths.Length; i++)
                    for (int iteration = 0; iteration < 3; iteration++)
                        Assert.Contains($"V8_RISK_NATIVE_SIZE ID=R-{i + 1:D3} BYTES={NativeBoundaryLengths[i]} SHA={Convert.ToHexString(SHA256.HashData(NativeBoundaryOracle(i)))} ITERATION={iteration} EOF",
                            evidence, StringComparison.Ordinal);
            if (mixed && !dense && NativeRandomRequested)
                foreach (int id in NativeRandomIds)
                    for (int iteration = 0; iteration < 3; iteration++)
                    {
                        byte[] oracle = NativeRandomOracle(id, iteration + 1);
                        Assert.Contains($"V8_RISK_RANDOM_NATIVE ID=R-{id:D3} ITERATION={iteration} BYTES={oracle.Length} SHA={Convert.ToHexString(SHA256.HashData(oracle))}", evidence, StringComparison.Ordinal);
                    }
            Assert.Contains("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS", evidence, StringComparison.Ordinal);
            Assert.Contains("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH", evidence, StringComparison.Ordinal);
            Assert.Contains("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH", evidence, StringComparison.Ordinal);
            if (mixedWindows)
            {
                Assert.Contains("V8_MIXED_WINDOWS_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT", evidence, StringComparison.Ordinal);
                Assert.Contains("V8_MIXED_WINDOWS_DOKAN_G1_G2_G3", evidence, StringComparison.Ordinal);
                if (auditTemp is not null)
                {
                    Assert.Contains("V8_R272_WINDOWS_APP_PROFILE_NUMERIC_ONLY POST_LOGIN_SIGNED_MOUNT_LOGOUT NO_OTHER_APP_FILES", evidence, StringComparison.Ordinal);
                    // The entire app/test child temp root is independently dedicated.
                    // Never follow reparse points or print/upload possible residual content.
                    var pending = new Stack<string>(); pending.Push(auditTemp);
                    while (pending.TryPop(out string? directory))
                    {
                        Assert.False((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0);
                        Assert.False(Directory.EnumerateFiles(directory).Any(),
                            "Unexpected file in isolated child temporary root.");
                        foreach (string sub in Directory.EnumerateDirectories(directory)) pending.Push(sub);
                    }
                    Console.WriteLine("V8_R272_WINDOWS_ISOLATED_TEMP_AFTER_PROCESS_EXIT NO_FILES");
                    await VerifyWindowsCrashReopenAsync();
                }
                Console.WriteLine($"V8_MIXED_NATIVE_WINDOWS_DOKAN_G1_G2_G3_RELOGIN EXPECTED_SHA={sha}");
            }
            else if (dense)
            {
                Assert.Contains($"V8_DENSE_NATIVE_WRITE PAGES={DensePageCount} PAGE_BYTES=1048576", evidence, StringComparison.Ordinal);
                Assert.Contains("V8_MIXED_LINUX_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT", evidence, StringComparison.Ordinal);
                Console.WriteLine($"V8_DENSE_NATIVE_LINUX_FUSE_G1_G2_G3_RELOGIN EXPECTED_SHA={sha}");
            }
            else if (mixedLinux)
            {
                Assert.Contains("V8_MIXED_LINUX_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT", evidence, StringComparison.Ordinal);
                Assert.Contains("V8_MIXED_LINUX_FUSE_G1_G2_G3", evidence, StringComparison.Ordinal);
                Console.WriteLine($"V8_MIXED_NATIVE_LINUX_FUSE_G1_G2_G3_RELOGIN EXPECTED_SHA={sha}");
            }
            else
            {
                if (windows) Assert.Contains("V8_PG_NORMAL_GUI_WINDOWS_DOKAN_STRICT", evidence, StringComparison.Ordinal);
                Console.WriteLine($"V8_PG_NATIVE_GUI_CONNECT_LOGIN_CREATE_SPARSE_REMOUNT_LOGOUT SHA={sha}");
            }
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
            if (auditTemp is not null && child.HasExited
                && Directory.Exists(auditTemp) && !Directory.EnumerateFileSystemEntries(auditTemp).Any())
                Directory.Delete(auditTemp);
        }

        async Task VerifyWindowsCrashReopenAsync()
        {
            Assert.True(OperatingSystem.IsWindows() && mixedWindows
                && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string root = Directory.CreateTempSubdirectory("qa-cistanas-r264-windows-").FullName;
            string crashTemp = Path.Combine(root, "crash"), reopenTemp = Path.Combine(root, "reopen");
            Directory.CreateDirectory(crashTemp); Directory.CreateDirectory(reopenTemp);
            string readyPath = Path.Combine(crashTemp, "ready.json");
            string profileBefore = ProfileDigest();
            var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
            string? letter = null;
            string expected = MixedWindowsFinalSha;
            try
            {
                var crash = NewChild("crash", crashTemp, "pg-r264-crash.trx");
                using (var live = Process.Start(crash) ?? throw new IOException("Crash fixture did not start."))
                {
                    var output = live.StandardOutput.ReadToEndAsync(ct);
                    var errors = live.StandardError.ReadToEndAsync(ct);
                    try
                    {
                        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        wait.CancelAfter(TimeSpan.FromMinutes(3));
                        while (!File.Exists(readyPath))
                        {
                            if (live.HasExited) throw new IOException("Crash fixture exited before confirmed mounted read.");
                            await Task.Delay(100, wait.Token);
                        }
                        Assert.False(live.HasExited);
                        Assert.InRange(new FileInfo(readyPath).Length, 1L, 1024L);
                        using var marker = JsonDocument.Parse(await File.ReadAllTextAsync(readyPath, ct));
                        var obj = marker.RootElement;
                        int testPid = obj.GetProperty("Pid").GetInt32();
                        Assert.True(testPid > 0 && testPid != Environment.ProcessId);
                        letter = obj.GetProperty("Letter").GetString();
                        Assert.True(letter is { Length: 1 } && letter[0] is >= 'T' and <= 'Z' && !occupied.Contains(letter));
                        Assert.Equal(expected, obj.GetProperty("Sha").GetString());
                        Assert.Equal("CistaNAS V8", new DriveInfo(letter!).VolumeLabel);
                        string path = Path.Combine(letter + @":\", MixedFileName);
                        await using (var file = File.OpenRead(path))
                            Assert.Equal(expected, Convert.ToHexString(await SHA256.HashDataAsync(file, ct)));
                        // Only the explicitly started synthetic dotnet-test child
                        // tree may be killed, not the PID supplied in the marker.
                        Assert.False(live.HasExited);
                        live.Kill(entireProcessTree: true);
                        await live.WaitForExitAsync(ct); await Task.WhenAll(output, errors);
                        Assert.NotEqual(0, live.ExitCode);
                    }
                    finally
                    {
                        if (!live.HasExited) { live.Kill(entireProcessTree: true); await live.WaitForExitAsync(); }
                    }
                }
                Assert.NotNull(letter);
                File.Delete(readyPath); // only our verified one-shot fixture marker
                using (var detach = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    detach.CancelAfter(TimeSpan.FromSeconds(45));
                    while (DriveInfo.GetDrives().Any(d => d.Name[..1].Equals(letter, StringComparison.OrdinalIgnoreCase)))
                        await Task.Delay(100, detach.Token);
                }
                NoResidualFiles(crashTemp);
                Assert.Equal(profileBefore, ProfileDigest());
                Console.WriteLine($"V8_R264_WINDOWS_ACTUAL_PROCESS_KILLED CONFIRMED_G3_SHA={expected} DRIVE_DISAPPEARED PROFILE_UNCHANGED TEMP_NO_FILES");
                const string reopenReport = "pg-r264-windows-reopen.trx";
                var resume = NewChild("reopen", reopenTemp, reopenReport);
                resume.Environment["CISTANAS_QA_PG_GUI_R264_DRIVE"] = letter;
                using (var reopened = Process.Start(resume) ?? throw new IOException("Reopen fixture did not start."))
                {
                    var output = reopened.StandardOutput.ReadToEndAsync(ct);
                    var errors = reopened.StandardError.ReadToEndAsync(ct);
                    try
                    {
                        await reopened.WaitForExitAsync(ct); await Task.WhenAll(output, errors);
                        Assert.Equal(0, reopened.ExitCode);
                    }
                    finally { if (!reopened.HasExited) { reopened.Kill(entireProcessTree: true); await reopened.WaitForExitAsync(); } }
                }
                string reportPath = Path.Combine(results, reopenReport);
                var reportXml = XDocument.Load(reportPath);
                var row = Assert.Single(reportXml.Descendants().Where(e => e.Name.LocalName == "UnitTestResult"));
                Assert.Equal("Passed", (string?)row.Attribute("outcome"));
                Assert.Contains($"V8_R264_WINDOWS_REOPEN_G3_FULL_SHA={expected} SAME_DRIVE DETACHED_LOGOUT", await File.ReadAllTextAsync(reportPath, ct), StringComparison.Ordinal);
                Assert.False(DriveInfo.GetDrives().Any(d => d.Name[..1].Equals(letter, StringComparison.OrdinalIgnoreCase)));
                NoResidualFiles(reopenTemp);
                Assert.Equal(profileBefore, ProfileDigest());
                Console.WriteLine($"V8_R264_WINDOWS_NORMAL_RELOGIN_REOPEN_G3_SHA={expected} SAME_DRIVE NO_LOCAL_RESIDUAL");
            }
            finally
            {
                // Never delete unknown residual data or force-unmount a drive;
                // only remove empty, independently created fixture directories.
                foreach (string dir in new[] { crashTemp, reopenTemp })
                    if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
                if (Directory.Exists(root) && !Directory.EnumerateFileSystemEntries(root).Any()) Directory.Delete(root);
            }
            ProcessStartInfo NewChild(string mode, string temp, string reportName)
            {
                var spec = new ProcessStartInfo(start.FileName)
                {
                    UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = start.WorkingDirectory
                };
                spec.Environment.Clear();
                foreach (var pair in start.Environment) spec.Environment[pair.Key] = pair.Value;
                foreach (string arg in start.ArgumentList)
                    spec.ArgumentList.Add(arg.StartsWith("trx;LogFileName=", StringComparison.Ordinal) ? "trx;LogFileName=" + reportName : arg);
                spec.Environment.Remove("CISTANAS_QA_PG_GUI_R272_PROFILE_AUDIT");
                spec.Environment.Remove("CISTANAS_QA_PG_GUI_R272_TEMP_ROOT");
                spec.Environment["TEMP"] = temp; spec.Environment["TMP"] = temp;
                spec.Environment["CISTANAS_QA_PG_GUI_R264_MODE"] = mode;
                spec.Environment["CISTANAS_QA_PG_GUI_R264_READY"] = readyPath;
                return spec;
            }
            static void NoResidualFiles(string root)
            {
                var pending = new Stack<string>(); pending.Push(root);
                while (pending.TryPop(out string? dir))
                {
                    Assert.False((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0);
                    Assert.False(Directory.EnumerateFiles(dir).Any(), "Unexpected residual file in dedicated child temporary root.");
                    foreach (string sub in Directory.EnumerateDirectories(dir)) pending.Push(sub);
                }
            }
            static string ProfileDigest()
            {
                string roaming = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CistaNAS");
                string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CistaNAS");
                Assert.True(Path.IsPathFullyQualified(roaming) && Path.IsPathFullyQualified(local) && !roaming.Equals(local, StringComparison.OrdinalIgnoreCase));
                if (Directory.Exists(roaming)) NoResidualFiles(roaming);
                string known = Path.Combine(local, "preview-limits.json");
                Assert.True(File.Exists(known) && (File.GetAttributes(known) & FileAttributes.ReparsePoint) == 0
                    && (File.GetAttributes(local) & FileAttributes.ReparsePoint) == 0
                    && !Directory.EnumerateDirectories(local).Any()
                    && Directory.EnumerateFiles(local).All(f => Path.GetFileName(f) == "preview-limits.json"));
                using var body = File.OpenRead(known);
                return Convert.ToHexString(SHA256.HashData(body));
            }
        }
    }
}
#endif
