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
    internal static bool MixedSparseRequested => Requested && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_ANDROID_MIXED_SPARSE") == "1";
    internal const string MixedFileName = "qa-v8-pg-android-sparse-g1.bin";
    internal const string MixedFinalSha = "85FA598FBA3749E24E49E19CAAD6FD882B10B04A034B92F4E4280A79D7E757B9";
    internal const int MixedLength = 17 * 1024 * 1024 + 37;
    internal static byte[] MixedOracle(int generation)
    {
        Assert.InRange(generation, 1, 3);
        byte[] data = new byte[MixedLength];
        for (int position = 0; position < data.Length; position++)
        {
            int value = position * 17 + (position >> 10) + (position >> 20) * 31 + 73;
            if (generation >= 2 && position == 12345) value ^= 0x55;
            if (generation >= 3 && position == 16 * 1024 * 1024 + 7) value ^= 0x77;
            data[position] = unchecked((byte)value);
        }
        return data;
    }

    internal static async Task RunAsync(Uri origin, byte[] certificate, byte[] rootCertificate, Guid deployment,
        Guid volume, V8SlotSignerPin pin, string loginPassword, byte[] communicationPassword, byte[] volumePassword,
        CancellationToken ct, bool mixed = false)
    {
        Assert.True(!mixed || MixedSparseRequested);
        Assert.True(OperatingSystem.IsLinux() && Requested && origin.IsLoopback && origin.Host == "127.0.0.1"
            && origin.Scheme == "https" && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        string adb = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_ANDROID_ADB") ?? "";
        Assert.True(Path.IsPathFullyQualified(adb) && File.Exists(adb));
        string[] files = mixed ? [MixedFileName, "qa-v8-pg-android-sparse-g2.bin", "qa-v8-pg-android-sparse-g3.bin"]
            : [V8StockPgNativeGuiQualification.FileName];
        string sha = Convert.ToHexString(SHA256.HashData(mixed ? MixedOracle(3) : V8StockPgNativeGuiQualification.Oracle()));
        if (mixed) Assert.Equal(MixedFinalSha, sha);
        Assert.Equal("qa-snapshot-owner", pin.UserId);
        Assert.Equal("synthetic-PG-login9!", loginPassword);
        Assert.Equal("synthetic fixture signed snapshot backup", Encoding.UTF8.GetString(communicationPassword));
        Assert.Equal("synthetic PG volume password", Encoding.UTF8.GetString(volumePassword));
        string mapping = $"tcp:{origin.Port}";
        string[] remoteFiles = files.Select(fileName => "/sdcard/Download/" + fileName).ToArray();
        using var stage = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stage.CancelAfter(TimeSpan.FromMinutes(mixed ? 8 : 5));
        var token = stage.Token;
        string dir = Directory.CreateTempSubdirectory("qa-v8-pg-android-").FullName;
        string dump = "/data/local/tmp/cistanas-pg-" + Guid.NewGuid().ToString("N") + ".xml";
        bool mapped = false;
        var pushed = new List<string>();
        string? previousRotation = null, previousAccelerometer = null;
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
            var lengths = new long[files.Length];
            for (int i = 0; i < files.Length; i++)
            {
                string remoteFile = remoteFiles[i], localFile = Path.Combine(dir, files[i]);
                await AdbAsync(token, "shell", "test ! -e " + remoteFile);
                byte[] source = mixed ? MixedOracle(i + 1) : V8StockPgNativeGuiQualification.Oracle();
                lengths[i] = source.LongLength;
                await File.WriteAllBytesAsync(localFile, source, token);
                // Only paths independently checked absent are eligible for cleanup if push fails partially.
                pushed.Add(remoteFile);
                await AdbAsync(token, "push", localFile, remoteFile);
                await AdbAsync(token, "shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
                    "-d", "file://" + remoteFile);
            }
            byte[] config = JsonSerializer.SerializeToUtf8Bytes(new
            {
                Origin = origin.AbsoluteUri, Certificate = Convert.ToBase64String(certificate),
                CertificateSha256 = Convert.ToHexString(SHA256.HashData(certificate)), Deployment = deployment,
                RecipientAccount = "", RecipientFingerprint = "", OwnerAccount = pin.UserId, OwnerFingerprint = pin.Fingerprint,
                OwnerCard = "", SlotId = Guid.Empty, VolumeId = volume, VideoFileId = Guid.Empty,
                Username = pin.UserId, LoginPassword = loginPassword, SlotPassword = "", ExpectedSha = sha,
                Mode = mixed ? "normal-owner-mixed-pg-sparse" : "normal-owner-strict-pg-stream", RootCertificate = Convert.ToBase64String(rootCertificate),
                VolumePassword = Encoding.UTF8.GetString(volumePassword),
                CommunicationPassword = Encoding.UTF8.GetString(communicationPassword),
                OwnerFiles = files, OwnerLengths = lengths
            });
            try
            {
                await ExecuteAsync(token, config, true, "shell", "-T",
                    "run-as " + Package + " sh -c 'mkdir -p files && cat > files/android-ui-ready.json'");
            }
            finally { CryptographicOperations.ZeroMemory(config); }
            if (mixed)
            {
                string initialRotation = (await AdbAsync(token, "shell", "settings", "get", "system", "user_rotation")).Trim();
                string initialAccelerometer = (await AdbAsync(token, "shell", "settings", "get", "system", "accelerometer_rotation")).Trim();
                Assert.Contains(initialRotation, new[] { "0", "1", "2", "3", "null" });
                Assert.Contains(initialAccelerometer, new[] { "0", "1", "null" });
                previousRotation = initialRotation; previousAccelerometer = initialAccelerometer;
                await AdbAsync(token, "shell", "settings", "put", "system", "accelerometer_rotation", "0");
                await AdbAsync(token, "shell", "settings", "put", "system", "user_rotation", "0");
            }
            await AdbAsync(token, "logcat", "-c");
            await AdbAsync(token, "shell", "am", "start", "-W", "-S", "-n", component);
            if (mixed)
            {
                await WaitLogAsync("ANDROID_OWNER_CANCEL_PICKER_OPEN", token);
                bool cancelled = false;
                for (int attempt = 0; attempt < 24 && !cancelled; attempt++)
                {
                    string? xml = await ReadPickerAsync(token);
                    if (xml is not null && XDocument.Parse(xml).Descendants("node").Any(n =>
                        (string?)n.Attribute("package") is "com.android.documentsui" or "com.google.android.documentsui"))
                    {
                        // Only the actual system DocumentsUI on the dedicated hosted
                        // smoke emulator is eligible for this Android Back action.
                        await AdbAsync(token, "shell", "input", "keyevent", "KEYCODE_BACK");
                        cancelled = true;
                    }
                    if (!cancelled) await Task.Delay(400, token);
                }
                Assert.True(cancelled, "Actual system picker was not observed for cancellation.");
                await WaitLogAsync("ANDROID_OWNER_CANCEL_PICKER_PASS NO_DRAFT NO_V8_MUTATION EMPTY_NAMESPACE PASSWORDS_CLEARED RETRY_READY", token);
                Console.WriteLine("V8_R278_ANDROID_REAL_DOCUMENTSUI_BACK_CANCEL NO_DRAFT NO_V8_MUTATION EMPTY_NAMESPACE RETRY_READY");
            }
            for (int i = 0; i < files.Length; i++)
            {
                string fileName = files[i];
                string pick = await WaitLogAsync($"ANDROID_OWNER_PICK_G{i + 1} NAME={fileName}", token);
                Assert.Contains("ANDROID_OWNER_CONNECT_PAGE_TO_LOGIN", pick, StringComparison.Ordinal);
                Assert.Contains(mixed ? "ANDROID_OWNER_MIXED_PG_V8_DEFAULT_V7_VISIBLE" : "ANDROID_OWNER_V8_PRIMARY_VOLUME_HOME", pick, StringComparison.Ordinal);
                Assert.Contains("ANDROID_OWNER_PIN_AND_VOLUME_CONFIRMED", pick, StringComparison.Ordinal);
                // Use actual DocumentsUI; no synthetic stream/selection injection.
                if (mixed && i == 1)
                {
                    // The actual DocumentsUI must survive both orientation changes
                    // before the existing normal picker-selection loop proceeds.
                    await WaitPickerRotationAsync("0", token);
                    await AdbAsync(token, "shell", "settings", "put", "system", "user_rotation", "1");
                    await WaitPickerRotationAsync("1", token);
                    await AdbAsync(token, "shell", "settings", "put", "system", "user_rotation", "0");
                    await WaitPickerRotationAsync("0", token);
                    Console.WriteLine("V8_R282_ANDROID_DOCUMENTSUI_REAL_ROTATION PORTRAIT_LANDSCAPE_PORTRAIT SAME_PICKER_PACKAGE");
                }
                bool selected = false, searchTyped = false;
                int drawerTaps = 0, downloadsTaps = 0, searchTaps = 0, xmlReads = 0, pickerReads = 0;
                bool lastDownloads = false, lastDrawer = false, lastSearch = false, lastEdit = false;
                for (int attempt = 0; attempt < 24 && !selected; attempt++)
                {
                    string? xml = await ReadPickerAsync(token);
                    if (xml is not null)
                    {
                        xmlReads++;
                        // Require the actual system DocumentsUI accessibility
                        // package, not a similarly labelled underlying app view.
                        var nodes = XDocument.Parse(xml).Descendants("node").Where(n =>
                            (string?)n.Attribute("package") is "com.android.documentsui" or "com.google.android.documentsui").ToArray();
                        if (nodes.Length > 0)
                        {
                            pickerReads++;
                            if (FindNode(nodes.Where(n => (string?)n.Attribute("class") != "android.widget.EditText"), fileName) is { } target)
                            {
                                await TapAsync(target, token); selected = true; break;
                            }
                            var downloads = FindNode(nodes, "Downloads", "ダウンロード");
                            var drawer = FindNode(nodes, "Show roots", "Open navigation drawer", "ルートを表示");
                            var search = FindNode(nodes, "Search", "Search files", "検索", "ファイルを検索")
                                ?? nodes.FirstOrDefault(n => ((string?)n.Attribute("resource-id"))?.EndsWith(":id/action_search", StringComparison.Ordinal) == true);
                            var edit = nodes.FirstOrDefault(n => (string?)n.Attribute("class") == "android.widget.EditText"
                                && ((string?)n.Attribute("resource-id"))?.EndsWith(":id/search_src_text", StringComparison.Ordinal) == true);
                            lastDownloads = downloads is not null; lastDrawer = drawer is not null;
                            lastSearch = search is not null; lastEdit = edit is not null;
                            if (!searchTyped && edit is not null)
                            {
                                // Real search field; only the exact generated ASCII
                                // name is typed and the actual named result is tapped.
                                await TapAsync(edit, token);
                                await AdbAsync(token, "shell", "input", "text", fileName);
                                await AdbAsync(token, "shell", "input", "keyevent", "66");
                                searchTyped = true;
                            }
                            else if (!searchTyped && downloads is not null && downloadsTaps < 2)
                            {
                                await TapAsync(downloads, token); downloadsTaps++;
                            }
                            else if (!searchTyped && drawer is not null && drawerTaps < 2 && downloadsTaps == 0)
                            {
                                await TapAsync(drawer, token); drawerTaps++;
                            }
                            else if (!searchTyped && search is not null && searchTaps < 2)
                            {
                                await TapAsync(search, token); searchTaps++;
                            }
                        }
                    }
                    await Task.Delay(500, token);
                }
                if (!selected)
                    Console.WriteLine($"QA_ANDROID_DOCUMENTSUI_DIAG GENERATION={i + 1} XML_READS={xmlReads} PICKER_READS={pickerReads} DOWNLOADS={lastDownloads} DRAWER={lastDrawer} SEARCH={lastSearch} EDIT={lastEdit} DRAWER_TAPS={drawerTaps} DOWNLOADS_TAPS={downloadsTaps} SEARCH_TAPS={searchTaps} SEARCH_TYPED={searchTyped}");
                Assert.True(selected, "The actual DocumentsUI did not expose the exact generated file.");
                if (mixed && i == 0)
                {
                    await WaitLogAsync("ANDROID_OWNER_R282_LIST_ROTATE_READY", token);
                    await AdbAsync(token, "shell", "settings", "put", "system", "user_rotation", "1");
                    await WaitLogAsync("ANDROID_OWNER_R282_LIST_LANDSCAPE_SAME_SCOPE", token);
                    await AdbAsync(token, "shell", "settings", "put", "system", "user_rotation", "0");
                    await WaitLogAsync("ANDROID_OWNER_R282_LIST_PORTRAIT_SAME_SCOPE NO_MUTATION NO_DRAFT", token);
                    Console.WriteLine("V8_R282_ANDROID_SIGNED_LIST_REAL_ROTATION PORTRAIT_LANDSCAPE_PORTRAIT SAME_SCOPE NO_MUTATION NO_DRAFT");
                }
            }
            string terminalMarker = mixed ? "ANDROID_OWNER_MIXED_PG_PATH_PASS G1_G2_G3 SAME_PID=" : "ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID=";
            string evidence = await WaitLogAsync(terminalMarker, token);
            for (int g = 1; g <= files.Length; g++)
            {
                Assert.Contains($"ANDROID_OWNER_PREPARED_G{g} PASSWORD_FIELDS_CLEARED", evidence, StringComparison.Ordinal);
                Assert.Contains($"ANDROID_OWNER_SAVED_G{g} FILE=", evidence, StringComparison.Ordinal);
            }
            Assert.Contains(mixed ? "ANDROID_OWNER_MIXED_PG_RELOGIN_SIGNED_SCOPE" : "ANDROID_OWNER_STRICT_PG_RELOGIN_SIGNED_SCOPE", evidence, StringComparison.Ordinal);
            Assert.Contains("LOGOUT", evidence, StringComparison.Ordinal);
            if (mixed)
            {
                Assert.Contains("ANDROID_OWNER_MIXED_PRIVATE_STORAGE_UNCHANGED NO_SECRET_FILES NO_KEYSTORE_ALIAS ONLY_PROFILE_AND_NUMERIC_PREFS",
                    evidence, StringComparison.Ordinal);
                // The exact synthetic test package is stopped before reading
                // its own durable preference XML. Never print the XML/values.
                await AdbAsync(token, "shell", "am", "force-stop", Package);
                string xml = await AdbAsync(token, "shell", "run-as", Package, "cat", "shared_prefs/cistanas_settings.xml");
                var map = XDocument.Parse(xml).Root ?? throw new InvalidDataException("Missing persistent preference XML.");
                var items = map.Elements().ToArray();
                Assert.True(map.Name.LocalName == "map" && items.Length == 2 && items.All(e => e.Name.LocalName == "string")
                    && items.Select(e => (string?)e.Attribute("name")).OrderBy(k => k, StringComparer.Ordinal)
                        .SequenceEqual(new[] { "preview_limits_v1", "server_profiles_v1" }, StringComparer.Ordinal),
                    "Only the two known nonsecret preference records may be durable.");
                using var profile = JsonDocument.Parse(items.Single(e => (string?)e.Attribute("name") == "server_profiles_v1").Value);
                var root = profile.RootElement;
                var url = origin.GetLeftPart(UriPartial.Authority);
                Assert.True(root.EnumerateObject().Select(p => p.Name).OrderBy(k => k, StringComparer.Ordinal)
                        .SequenceEqual(new[] { "Profiles", "SelectedUrl" }, StringComparer.Ordinal)
                    && root.GetProperty("SelectedUrl").GetString() == url
                    && root.GetProperty("Profiles").GetArrayLength() == 1,
                    "Unexpected durable profile shape.");
                var entry = root.GetProperty("Profiles")[0];
                Assert.True(entry.EnumerateObject().Select(p => p.Name).OrderBy(k => k, StringComparer.Ordinal)
                        .SequenceEqual(new[] { "Name", "Url" }, StringComparer.Ordinal)
                    && entry.GetProperty("Name").GetString() == "Android owner UI fixture"
                    && entry.GetProperty("Url").GetString() == url, "Unexpected durable profile fields.");
                using var preview = JsonDocument.Parse(items.Single(e => (string?)e.Attribute("name") == "preview_limits_v1").Value);
                var numeric = new[] { "ImageFileMiB", "ImageDecodedMiB", "TextKiB", "TotalMiB" };
                var limits = preview.RootElement;
                Assert.True(numeric.All(k => limits.TryGetProperty(k, out var v) && v.TryGetInt32(out _))
                    && limits.GetProperty("TextKiB").GetInt32() == 8
                    && limits.EnumerateObject().All(p => numeric.Contains(p.Name, StringComparer.Ordinal)
                        || p.Name == "IsValid" && p.Value.ValueKind == JsonValueKind.True),
                    "Only numeric preview limits may be persisted.");
                await AdbAsync(token, "shell", "run-as", Package, "test", "!", "-e", "files/android-ui-ready.json");
                Console.WriteLine("V8_MIXED_NATIVE_ANDROID_DURABLE_PREFERENCES_ONLY AFTER_PROCESS_STOP NO_FIXTURE_CONFIG");
                await VerifySyntheticNativeViewerLockAsync(token);
            }
            // The parent independently reads and compares the exact ciphertext-backed
            // file in the stopped PostgreSQL/SeaweedFS pair after this child returns.
            Console.WriteLine(mixed
                ? $"V8_MIXED_NATIVE_ANDROID_DEFAULT_V7_VISIBLE_G1_G2_G3_RELOGIN EXPECTED_SHA={sha}"
                : $"V8_PG_NATIVE_ANDROID_CONNECT_LOGIN_PICKER_SAVE_RELOGIN_LOGOUT EXPECTED_SHA={sha}");
            string results = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")!;
            Directory.CreateDirectory(results);
            await File.WriteAllTextAsync(Path.Combine(results, mixed ? "pg-mixed-native-android.log" : "pg-stock-native-android.log"), evidence, token);
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            try { await AdbAsync(cleanup.Token, "shell", "am", "force-stop", Package); } catch { }
            foreach (string remoteFile in pushed)
                try { await AdbAsync(cleanup.Token, "shell", "rm", "-f", remoteFile); } catch { }
            try { await AdbAsync(cleanup.Token, "shell", "rm", "-f", dump); } catch { }
            try
            {
                try
                {
                    if (previousRotation is not null)
                        await RestoreRotationSettingAsync("user_rotation", previousRotation, cleanup.Token);
                }
                finally
                {
                    if (previousAccelerometer is not null)
                        await RestoreRotationSettingAsync("accelerometer_rotation", previousAccelerometer, cleanup.Token);
                }
            }
            finally
            {
                if (mapped) await AdbAsync(cleanup.Token, "reverse", "--remove", mapping);
                Directory.Delete(dir, recursive: true);
            }
        }

        async Task VerifySyntheticNativeViewerLockAsync(CancellationToken stop)
        {
            // The outer method already proved exact hosted emulator/package
            // isolation. No real telephone, real login, or real keyguard PIN.
            const string activity = Package + "/com.cistanas.mobile.StreamingSmokeActivity";
            string original = (await AdbAsync(stop, "shell", "settings", "get", "secure", "lock_screen_lock_after_timeout")).Trim();
            Assert.True(original == "null" || int.TryParse(original, NumberStyles.None, CultureInfo.InvariantCulture, out _));
            bool changed = false, sleeping = false;
            try
            {
                // The hosted AVD is freshly created and discarded after this run.
                // Enable its noncredential lock screen if configured as None;
                // never clear a credential, disable a lock screen, or weaken security.
                string disabled = (await AdbAsync(stop, "shell", "locksettings", "get-disabled")).Trim();
                Assert.True(disabled is "true" or "false");
                if (disabled == "true")
                    await AdbAsync(stop, "shell", "locksettings", "set-disabled", "false");
                Assert.Equal("false", (await AdbAsync(stop, "shell", "locksettings", "get-disabled")).Trim());
                Console.WriteLine("V8_R283_ANDROID_DISPOSABLE_SWIPE_LOCK_ENABLED PRIOR_DISABLED=" + disabled);
                changed = true;
                // Shorten only this disposable emulator's lock delay so the
                // real power action produces an observable keyguard transition.
                await AdbAsync(stop, "shell", "settings", "put", "secure", "lock_screen_lock_after_timeout", "0");
                Assert.Equal("0", (await AdbAsync(stop, "shell", "settings", "get", "secure", "lock_screen_lock_after_timeout")).Trim());
                await AdbAsync(stop, "logcat", "-c");
                await AdbAsync(stop, "shell", "am", "start", "-W", "-S", "-n", activity,
                    "--ez", "v8-video", "true", "--ez", "r283-lock", "true");
                await WaitSmokeAsync("V8_R283_NATIVE_VIEWER_LOCK_READY", stop);
                sleeping = true;
                await AdbAsync(stop, "shell", "input", "keyevent", "KEYCODE_SLEEP");
                await WaitSmokeAsync("V8_R283_NATIVE_VIEWER_SLEEP_PAUSED SECURE_FLAG_RETAINED", stop);
                // Some Android builds present keyguard only when the display
                // wakes. Observe actual locked state before any swipe dismissal.
                await AdbAsync(stop, "shell", "input", "keyevent", "KEYCODE_WAKEUP");
                await WaitSmokeAsync("V8_R283_NATIVE_VIEWER_LOCKED_PAUSED SECURE_FLAG_RETAINED", stop);
                // Only the fresh emulator's nonsecure swipe keyguard. Never
                // enter credentials or bypass a protected user device.
                await AdbAsync(stop, "shell", "input", "keyevent", "82");
                await WaitSmokeAsync("V8_R283_NATIVE_VIEWER_UNLOCKED_MANUAL_RESUME", stop);
                sleeping = false;
                string log = await WaitSmokeAsync("V8_NATIVE_REPEAT_PASS OPENS=2 FULL_SHA=", stop);
                Assert.Contains("CACHE_CLEAR", log, StringComparison.Ordinal);
                string results = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")!;
                Directory.CreateDirectory(results);
                await File.WriteAllTextAsync(Path.Combine(results, "android-synthetic-native-viewer-lock.log"), log, stop);
                Console.WriteLine("V8_R283_ANDROID_REAL_KEYGUARD_SYNTHETIC_PINNED_VIEWER PAUSED_ON_LOCK MANUAL_RESUME_SAME_PID SECURE_FLAG CACHE_CLEAR");
            }
            finally
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                try
                {
                    if (sleeping)
                    {
                        await AdbAsync(cleanup.Token, "shell", "input", "keyevent", "KEYCODE_WAKEUP");
                        await AdbAsync(cleanup.Token, "shell", "input", "keyevent", "82");
                    }
                    await AdbAsync(cleanup.Token, "shell", "am", "force-stop", Package);
                }
                finally
                {
                    if (changed)
                    {
                        if (original == "null") await AdbAsync(cleanup.Token, "shell", "settings", "delete", "secure", "lock_screen_lock_after_timeout");
                        else await AdbAsync(cleanup.Token, "shell", "settings", "put", "secure", "lock_screen_lock_after_timeout", original);
                        Assert.Equal(original, (await AdbAsync(cleanup.Token, "shell", "settings", "get", "secure", "lock_screen_lock_after_timeout")).Trim());
                    }
                }
            }
        }

        async Task<string> WaitSmokeAsync(string marker, CancellationToken stop)
        {
            while (true)
            {
                string logs = await AdbAsync(stop, "logcat", "-d", "-s", "CistaNASSmoke:I", "AndroidRuntime:E");
                bool failed = logs.Contains("FAIL", StringComparison.Ordinal) || logs.Contains("FATAL EXCEPTION", StringComparison.Ordinal);
                if (failed || logs.Contains(marker, StringComparison.Ordinal))
                {
                    // Preserve the isolated synthetic smoke evidence even if the
                    // assertion fails, before the outer cleanup stops the app.
                    string results = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RESULTS")!;
                    Directory.CreateDirectory(results);
                    await File.WriteAllTextAsync(Path.Combine(results, "android-synthetic-native-viewer-lock.log"),
                        logs.Length > 32768 ? logs[^32768..] : logs, stop);
                    if (failed) throw new InvalidDataException("Synthetic native viewer lock qualification failed.");
                    return logs;
                }
                await Task.Delay(250, stop);
            }
        }

        async Task RestoreRotationSettingAsync(string name, string value, CancellationToken stop)
        {
            if (value == "null") await AdbAsync(stop, "shell", "settings", "delete", "system", name);
            else await AdbAsync(stop, "shell", "settings", "put", "system", name, value);
            Assert.Equal(value, (await AdbAsync(stop, "shell", "settings", "get", "system", name)).Trim());
        }

        async Task WaitPickerRotationAsync(string rotation, CancellationToken stop)
        {
            for (int attempt = 0; attempt < 24; attempt++)
            {
                string? xml = await ReadPickerAsync(stop);
                if (xml is not null)
                {
                    var document = XDocument.Parse(xml);
                    if ((string?)document.Root?.Attribute("rotation") == rotation
                        && document.Descendants("node").Any(n =>
                            (string?)n.Attribute("package") is "com.android.documentsui" or "com.google.android.documentsui"))
                        return;
                }
                await Task.Delay(400, stop);
            }
            throw new InvalidDataException("Actual DocumentsUI orientation was not observed.");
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
