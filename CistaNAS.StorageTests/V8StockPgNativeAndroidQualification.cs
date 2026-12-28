#if CISTANAS_PG_NATIVE_QA
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>Only the dedicated hosted Android emulator and synthetic stock PG fixture.</summary>
internal static class V8StockPgNativeAndroidQualification
{
    private const string Package = "com.cistanas.mobile.smoke";
    private const string Serial = "emulator-5554";
    internal static bool Requested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_ANDROID_SERIAL") == Serial;

    internal static async Task RunAsync(Uri origin, byte[] certificate, byte[] rootCertificate, Guid deployment,
        Guid volume, V8SlotSignerPin pin, string loginPassword, byte[] communicationPassword, byte[] volumePassword,
        CancellationToken ct)
    {
        Assert.True(OperatingSystem.IsLinux() && Requested && origin.IsLoopback && origin.Host == "127.0.0.1"
            && origin.Scheme == "https" && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        string adb = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_ANDROID_ADB") ?? "";
        Assert.True(Path.IsPathFullyQualified(adb) && File.Exists(adb));
        string fileName = V8StockPgNativeGuiQualification.FileName;
        byte[] source = V8StockPgNativeGuiQualification.Oracle();
        string sha = Convert.ToHexString(SHA256.HashData(source));
        Assert.Equal("qa-snapshot-owner", pin.UserId);
        Assert.Equal("synthetic-PG-login9!", loginPassword);
        Assert.Equal("synthetic fixture signed snapshot backup", Encoding.UTF8.GetString(communicationPassword));
        Assert.Equal("synthetic PG volume password", Encoding.UTF8.GetString(volumePassword));
        string remoteFile = "/sdcard/Download/" + fileName, mapping = $"tcp:{origin.Port}";
        using var stage = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stage.CancelAfter(TimeSpan.FromMinutes(5));
        var token = stage.Token;
        string dir = Directory.CreateTempSubdirectory("qa-v8-pg-android-").FullName;
        string localFile = Path.Combine(dir, fileName), dump = "/data/local/tmp/cistanas-pg-" + Guid.NewGuid().ToString("N") + ".xml";
        bool mapped = false, pushed = false;
        try
        {
            var devices = (await ExecuteAsync(token, null, false, "devices")).Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim()).Where(l => !l.StartsWith("List of devices", StringComparison.Ordinal)).ToArray();
            Assert.Equal(new[] { Serial + "\tdevice" }, devices);
            Assert.Equal("1", (await AdbAsync(token, "shell", "getprop", "sys.boot_completed")).Trim());
            Assert.Contains("package:", await AdbAsync(token, "shell", "pm", "path", Package), StringComparison.Ordinal);
            string component = (await AdbAsync(token, "shell", "cmd", "package", "resolve-activity", "--brief", "-a",
                "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", Package))
                .Split('\n', StringSplitOptions.RemoveEmptyEntries).Last().Trim();
            Assert.StartsWith(Package + "/", component);
            Assert.DoesNotContain(mapping, await AdbAsync(token, "reverse", "--list"), StringComparison.Ordinal);
            await AdbAsync(token, "reverse", mapping, mapping); mapped = true;
            await AdbAsync(token, "shell", "test ! -e " + remoteFile);
            await File.WriteAllBytesAsync(localFile, source, token);
            await AdbAsync(token, "push", localFile, remoteFile); pushed = true;
            await AdbAsync(token, "shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
                "-d", "file://" + remoteFile);
            byte[] config = JsonSerializer.SerializeToUtf8Bytes(new
            {
                Origin = origin.AbsoluteUri, Certificate = Convert.ToBase64String(certificate),
                CertificateSha256 = Convert.ToHexString(SHA256.HashData(certificate)), Deployment = deployment,
                RecipientAccount = "", RecipientFingerprint = "", OwnerAccount = pin.UserId, OwnerFingerprint = pin.Fingerprint,
                OwnerCard = "", SlotId = Guid.Empty, VolumeId = volume, VideoFileId = Guid.Empty,
                Username = pin.UserId, LoginPassword = loginPassword, SlotPassword = "", ExpectedSha = sha,
                Mode = "normal-owner-strict-pg-stream", RootCertificate = Convert.ToBase64String(rootCertificate),
                VolumePassword = Encoding.UTF8.GetString(volumePassword),
                CommunicationPassword = Encoding.UTF8.GetString(communicationPassword),
                OwnerFiles = new[] { fileName }, OwnerLengths = new[] { (long)source.Length }
            });
            try
            {
                await ExecuteAsync(token, config, true, "shell", "-T",
                    "run-as " + Package + " sh -c 'mkdir -p files && cat > files/android-ui-ready.json'");
            }
            finally { CryptographicOperations.ZeroMemory(config); }
            await AdbAsync(token, "logcat", "-c");
            await AdbAsync(token, "shell", "am", "start", "-W", "-S", "-n", component);
            string pick = await WaitLogAsync("ANDROID_OWNER_PICK_G1 NAME=" + fileName, token);
            Assert.Contains("ANDROID_OWNER_CONNECT_PAGE_TO_LOGIN", pick, StringComparison.Ordinal);
            Assert.Contains("ANDROID_OWNER_V8_PRIMARY_VOLUME_HOME", pick, StringComparison.Ordinal);
            Assert.Contains("ANDROID_OWNER_PIN_AND_VOLUME_CONFIRMED", pick, StringComparison.Ordinal);
            // Use the actual platform DocumentsUI; no stream/selection injection.
            bool selected = false, openedDrawer = false, openedDownloads = false;
            for (int attempt = 0; attempt < 24 && !selected; attempt++)
            {
                string? xml = await ReadPickerAsync(token);
                if (xml is not null)
                {
                    var nodes = XDocument.Parse(xml).Descendants("node").ToArray();
                    if (FindNode(nodes, fileName) is { } target)
                    {
                        await TapAsync(target, token); selected = true; break;
                    }
                    if (!openedDownloads && FindNode(nodes, "Downloads", "ダウンロード") is { } downloads)
                    {
                        await TapAsync(downloads, token); openedDownloads = true;
                    }
                    else if (!openedDrawer && FindNode(nodes, "Show roots", "Open navigation drawer", "ルートを表示") is { } drawer)
                    {
                        await TapAsync(drawer, token); openedDrawer = true;
                    }
                }
                await Task.Delay(500, token);
            }
            Assert.True(selected, "The actual DocumentsUI did not expose the exact generated file.");
            string evidence = await WaitLogAsync("ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID=", token);
            foreach (string marker in new[] { "ANDROID_OWNER_PREPARED_G1 PASSWORD_FIELDS_CLEARED", "ANDROID_OWNER_SAVED_G1 FILE=",
                "ANDROID_OWNER_STRICT_PG_RELOGIN_SIGNED_SCOPE", "ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID=" })
                Assert.Contains(marker, evidence, StringComparison.Ordinal);
            Assert.Contains("LOGOUT", evidence, StringComparison.Ordinal);
            // The parent independently reads and compares the exact ciphertext-backed
            // file in the stopped PostgreSQL/SeaweedFS pair after this child returns.
            Console.WriteLine($"V8_PG_NATIVE_ANDROID_CONNECT_LOGIN_PICKER_SAVE_RELOGIN_LOGOUT EXPECTED_SHA={sha}");
            string results = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")!;
            Directory.CreateDirectory(results);
            await File.WriteAllTextAsync(Path.Combine(results, "pg-stock-native-android.log"), evidence, token);
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            try { await AdbAsync(cleanup.Token, "shell", "am", "force-stop", Package); } catch { }
            try { if (pushed) await AdbAsync(cleanup.Token, "shell", "rm", "-f", remoteFile); } catch { }
            try { await AdbAsync(cleanup.Token, "shell", "rm", "-f", dump); } catch { }
            if (mapped) await AdbAsync(cleanup.Token, "reverse", "--remove", mapping);
            Directory.Delete(dir, recursive: true);
        }

        async Task<string> WaitLogAsync(string marker, CancellationToken stop)
        {
            while (true)
            {
                string logs = await AdbAsync(stop, "logcat", "-d", "-s", "CistaNASAndroidUi:I", "AndroidRuntime:E");
                if (logs.Contains("ANDROID_OWNER_PATH_FAIL", StringComparison.Ordinal) || logs.Contains("FATAL EXCEPTION", StringComparison.Ordinal))
                    throw new InvalidDataException("Android strict UI fixture failed: " + string.Join("\n", logs.Split('\n')
                        .Where(l => l.Contains("ANDROID_OWNER_", StringComparison.Ordinal) || l.Contains("FATAL EXCEPTION", StringComparison.Ordinal)).TakeLast(14)));
                if (logs.Contains(marker, StringComparison.Ordinal)) return logs;
                await Task.Delay(500, stop);
            }
        }

        async Task<string?> ReadPickerAsync(CancellationToken stop)
        {
            // Some transitional windows are not idle; retry only the read-only UI hierarchy.
            try
            {
                await AdbAsync(stop, "shell", "uiautomator", "dump", dump);
                string xml = await AdbAsync(stop, "shell", "cat", dump);
                return xml.StartsWith("<?xml", StringComparison.Ordinal) ? xml : null;
            }
            catch (IOException) { return null; }
        }

        static XElement? FindNode(IEnumerable<XElement> nodes, params string[] labels)
            => nodes.FirstOrDefault(n => labels.Any(label => (string?)n.Attribute("text") == label
                || (string?)n.Attribute("content-desc") == label));

        async Task TapAsync(XElement node, CancellationToken stop)
        {
            // Bounds come from the exact visible named accessibility node on this dedicated picker.
            var m = Regex.Match((string?)node.Attribute("bounds") ?? "", @"^\[(\d+),(\d+)\]\[(\d+),(\d+)\]$");
            Assert.True(m.Success);
            int x1 = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture), y1 = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
            int x2 = int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture), y2 = int.Parse(m.Groups[4].Value, CultureInfo.InvariantCulture);
            Assert.True(x2 > x1 && y2 > y1);
            await AdbAsync(stop, "shell", "input", "tap", ((x1+x2)/2).ToString(CultureInfo.InvariantCulture), ((y1+y2)/2).ToString(CultureInfo.InvariantCulture));
        }

        Task<string> AdbAsync(CancellationToken stop, params string[] args) => ExecuteAsync(stop, null, true, args);

        async Task<string> ExecuteAsync(CancellationToken stop, byte[]? input, bool targeted, params string[] args)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromSeconds(40));
            var spec = new ProcessStartInfo(adb) { UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, RedirectStandardInput = input is not null };
            if (targeted) { spec.ArgumentList.Add("-s"); spec.ArgumentList.Add(Serial); }
            foreach (string arg in args) spec.ArgumentList.Add(arg);
            using var process = Process.Start(spec) ?? throw new IOException("ADB fixture command did not start.");
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                if (input is not null)
                {
                    await process.StandardInput.BaseStream.WriteAsync(input, timeout.Token);
                    process.StandardInput.Close();
                }
                await Task.WhenAll(process.WaitForExitAsync(timeout.Token), stdout, stderr);
                if (process.ExitCode != 0) throw new IOException("Isolated ADB command failed: " + args[0]);
                return await stdout;
            }
            finally
            {
                if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync(); }
            }
        }
    }
}
#endif
