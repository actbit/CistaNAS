#if CISTANAS_PG_BROWSER_QA
using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml.Linq;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>Runs only the actual product desktop GUI and Linux kernel mount against the disposable stock PG writer.</summary>
internal static class V8StockPgNativeGuiQualification
{
    internal const string FileName = "pg-native-gui-sparse.bin";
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
        byte[] volumePassword, CancellationToken ct)
    {
        Assert.True(OperatingSystem.IsLinux() && origin.IsLoopback && origin.Scheme == "https");
        Assert.True(File.Exists(project) && File.Exists(caPath) && File.Exists("/dev/fuse"));
        string results = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")
            ?? throw new InvalidOperationException("Missing isolated GUI results directory."));
        Directory.CreateDirectory(results);
        const string reportName = "pg-stock-native-gui.trx";
        string report = Path.Combine(results, reportName);
        Assert.False(File.Exists(report));
        var start = new ProcessStartInfo("xvfb-run")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(project)!
        };
        foreach (string arg in new[] { "-a", "dotnet", "test", project, "--no-build", "-c", "Release",
            "--filter", "FullyQualifiedName=CistaNAS.Tests.V8NamedSequentialOwnerReopenHttpsTests.PostgreSqlNormalGuiMountCreatesSparseFileAndRemounts",
            "--logger", "console;verbosity=normal", "--logger", "trx;LogFileName=" + reportName,
            "--results-directory", results })
            start.ArgumentList.Add(arg);
        // Only this generated fixture CA is trusted in the child process; product TLS validation remains intact.
        start.Environment["SSL_CERT_FILE"] = caPath;
        start.Environment["CISTANAS_QA_V8_FUSE_DIAGNOSTICS"] = "1";
        foreach (string key in start.Environment.Keys.Where(k => k.StartsWith("CISTANAS_QA_PAIRED_", StringComparison.Ordinal)
            || k.StartsWith("AWS_", StringComparison.Ordinal)).ToArray())
            start.Environment.Remove(key);
        void Set(string suffix, string value) => start.Environment["CISTANAS_QA_PG_GUI_" + suffix] = value;
        Set("ORIGIN", origin.AbsoluteUri);
        Set("DEPLOYMENT", deployment.ToString("D"));
        Set("VOLUME", volume.ToString("D"));
        Set("OWNER", pin.UserId);
        Set("FINGERPRINT", pin.Fingerprint);
        Set("LOGIN_PASSWORD", loginPassword);
        Set("COMMUNICATION_PASSWORD", Convert.ToBase64String(communicationPassword));
        Set("VOLUME_PASSWORD", Convert.ToBase64String(volumePassword));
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
            Assert.EndsWith(".PostgreSqlNormalGuiMountCreatesSparseFileAndRemounts", (string?)result.Attribute("testName"));
            string evidence = await File.ReadAllTextAsync(report, ct);
            string sha = Convert.ToHexString(SHA256.HashData(Oracle()));
            for (int i = 0; i < 3; i++)
            {
                Assert.Contains($"V8_PG_NORMAL_GUI_NATIVE_G1_SHA {sha} ITERATION={i} BYTES={Oracle().Length}", evidence, StringComparison.Ordinal);
                Assert.Contains($"V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED {i}", evidence, StringComparison.Ordinal);
            }
            Assert.Contains("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS", evidence, StringComparison.Ordinal);
            Assert.Contains("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH", evidence, StringComparison.Ordinal);
            Assert.Contains("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH", evidence, StringComparison.Ordinal);
            Console.WriteLine($"V8_PG_NATIVE_GUI_CONNECT_LOGIN_CREATE_SPARSE_REMOUNT_LOGOUT SHA={sha}");
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
        }
    }
}
#endif
