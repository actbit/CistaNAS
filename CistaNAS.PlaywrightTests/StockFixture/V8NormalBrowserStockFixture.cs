using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Playwright;
using Xunit;

namespace CistaNAS.Tests;

/// <summary>Linked into the isolated CI test harness (not the ordinary
/// Playwright project). The stock writer and independent reader are prepared
/// by the existing signed SQLite/local fixture, not an intercepted API.</summary>
public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8NormalReadProgramFact]
    public Task NormalHttpsBrowserOwnerReadsStockAndIndependentPair()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalHttpsWriterProgram: true, normalExpandedCapacity: true, normalBrowser: UseNormalBrowserAsync);

    private const string BrowserUploadName = "browser-stream-fixture.bin";
    private static byte[] BrowserUploadOracle(int generation) => Enumerable.Range(0, 2 * 1024 * 1024 + 31 + generation * 37)
        .Select(i => (byte)(i * 29 + generation * 17)).ToArray();

    private static async Task UseNormalBrowserAsync(NormalBrowserCase fixture)
    {
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        // This fresh test-only context trusts the generated, isolated loopback
        // fixture certificate, exactly as the existing Playwright fixture does.
        await using var context = await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true, AcceptDownloads = true });
        // Native OS picker is not automated in headless CI. Only its chosen
        // handle is substituted with a real isolated browser FileSystem API
        // file, permitting actual transactional write + readback verification.
        await context.AddInitScriptAsync("""
            Object.defineProperty(window, 'showSaveFilePicker', { configurable: true,
                value: async () => (await navigator.storage.getDirectory()).getFileHandle('v8-export-fixture.bin', { create: true }) });
            """);
        var page = await context.NewPageAsync();
        int chunks = 0, writes = 0, limited = 0, setupProbes = 0;
        page.Response += (_, response) =>
        {
            if (response.Status != 429) return;
            Interlocked.Increment(ref limited);
            // No URL, identity, query, or response body is logged.
            var path = new Uri(response.Url).AbsolutePath;
            string routeKind = path == "/api/v1/auth/has-users" ? "setup-probe"
                : path == "/api/v1/auth/login" ? "login"
                : path == "/api/v1/volumes" ? "legacy-list"
                : path.Contains("/key-envelope", StringComparison.Ordinal) ? "envelope"
                : path.Contains("/receiver-slots", StringComparison.Ordinal) ? "receiver"
                : path.Contains("/api/v8/", StringComparison.Ordinal) ? "other-v8" : "other";
            Console.WriteLine($"V8_BROWSER_STOCK_RATE_LIMITED KIND={routeKind}");
        };
        page.Request += (_, request) =>
        {
            if (new Uri(request.Url).AbsolutePath == "/api/v1/auth/has-users") Interlocked.Increment(ref setupProbes);
            if (request.Method is "POST" or "PUT" && new Uri(request.Url).AbsolutePath.Contains("/api/v8/", StringComparison.Ordinal))
                Interlocked.Increment(ref writes);
            if (new Uri(request.Url).AbsolutePath.Contains("/api/v8/owner/volumes/", StringComparison.Ordinal)
                && new Uri(request.Url).AbsolutePath.Contains("/chunks/", StringComparison.Ordinal))
                Interlocked.Increment(ref chunks);
        };
        fixture.Stop.ThrowIfCancellationRequested();
        await page.GotoAsync(new Uri(fixture.Origin, "/login").AbsoluteUri);
        await page.Locator("form input").Nth(0).FillAsync(fixture.UserName);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(fixture.LoginPassword);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-owner");
        async Task Fill(string selector, string value)
        {
            await page.Locator(selector).FillAsync(value);
            await page.Locator(selector).PressAsync("Tab");
        }
        await Fill("#v8-deployment", fixture.Deployment.ToString("D"));
        await Fill("#v8-owner-id", fixture.OwnerPin.UserId);
        await Fill("#v8-owner-fingerprint", fixture.OwnerPin.Fingerprint);
        await page.Locator("#v8-owner-connect").ClickAsync();
        await page.Locator("#v8-owner-confirmed").WaitForAsync(new() { Timeout = 60000 });
        await page.GetByRole(AriaRole.Button, new() { Name = fixture.Volume.ToString("D"), Exact = true }).ClickAsync();
        string pass = Encoding.UTF8.GetString(fixture.VolumePassword);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await page.Locator("#v8-owner-namespace").WaitForAsync(new() { Timeout = 60000 });
        await page.GetByText("RAMプレビュー設定", new() { Exact = true }).ClickAsync();
        await Fill("#v8-text-limit", "1");
        await page.Locator("#v8-preview-limit-save").ClickAsync();
        await page.GetByText("端末内の設定を保存しました。", new() { Exact = true }).WaitForAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-text-preview").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Contains("設定上限", await page.Locator("#v8-owner-error").InnerTextAsync());
        Assert.Equal(0, Volatile.Read(ref chunks));
        await Fill("#v8-text-limit", "8");
        await page.Locator("#v8-preview-limit-save").ClickAsync();
        await page.GetByText("端末内の設定を保存しました。", new() { Exact = true }).WaitForAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-text-preview").ClickAsync();
        await page.Locator("#v8-owner-preview-text").WaitForAsync(new() { Timeout = 60000 });
        string text = await page.Locator("#v8-owner-preview-text").TextContentAsync() ?? throw new InvalidDataException();
        byte[] actual = Encoding.UTF8.GetBytes(text);
        try
        {
            Assert.Equal(fixture.Oracle, actual);
            Assert.True(Volatile.Read(ref chunks) > 0);
            Console.WriteLine($"V8_NORMAL_BROWSER_STOCK_TEXT_SHA {Convert.ToHexString(SHA256.HashData(actual))} PHASE={fixture.Phase} BYTES={actual.Length} LIMIT_BEFORE_BODY");
        }
        finally { CryptographicOperations.ZeroMemory(actual); }
        await Fill("#v8-decoded-limit", "1");
        await page.Locator("#v8-preview-limit-save").ClickAsync();
        await page.GetByText("端末内の設定を保存しました。", new() { Exact = true }).WaitForAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.ImageName, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-image-preview").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Contains("設定上限", await page.Locator("#v8-owner-error").InnerTextAsync());
        Assert.False(await page.Locator("#v8-owner-preview-image").IsVisibleAsync());
        await Fill("#v8-decoded-limit", "2");
        await page.Locator("#v8-preview-limit-save").ClickAsync();
        await page.GetByText("端末内の設定を保存しました。", new() { Exact = true }).WaitForAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.ImageName, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-image-preview").ClickAsync();
        await page.Locator("#v8-owner-preview-image").WaitForAsync(new() { State = WaitForSelectorState.Visible, Timeout = 60000 });
        var pixels = await page.Locator("#v8-owner-preview-image").EvaluateAsync<int[]>(
            "c => [c.width,c.height,...c.getContext('2d').getImageData(300,300,1,1).data]");
        Assert.Equal(6, pixels.Length);
        Assert.Equal(601, pixels[0]); Assert.Equal(601, pixels[1]);
        Assert.InRange(pixels[2], 238, 242); Assert.InRange(pixels[3], 18, 22);
        Assert.InRange(pixels[4], 78, 82); Assert.Equal(255, pixels[5]);
        Console.WriteLine($"V8_NORMAL_BROWSER_STOCK_PHOTO_CANVAS 601x601 PHASE={fixture.Phase} DECODED_CAP_REFUSED PIXEL_VERIFIED");
        // A real ordinary browser path, across three independent server phases:
        // 34 + 33 + 33 opens, exactly 50 text and 50 photo. The fixture's
        // existing signed bytes, password entry, and default rate limits are
        // used; close must remove all preview controls/content every time.
        // Video is not a browser V8 preview feature and is tested separately.
        int count = fixture.Phase switch { 0 => 34, 1 or 2 => 33, _ => throw new InvalidDataException() };
        int textCount = 0, imageCount = 0, previewDownloads = 0;
        int chunkStart = Volatile.Read(ref chunks), writeStart = Volatile.Read(ref writes);
        int rateStart = Volatile.Read(ref limited);
        var revisionBefore = await page.Locator("#v8-owner-revision").TextContentAsync();
        bool measuring = false;
        page.Download += (_, _) => { if (measuring) Interlocked.Increment(ref previewDownloads); };
        double heapBefore = await page.EvaluateAsync<double>("() => performance.memory?.usedJSHeapSize ?? -1");
        var elapsed = Stopwatch.StartNew();
        await page.GetByRole(AriaRole.Button, new() { Name = "プレビューを閉じる", Exact = true }).ClickAsync();
        measuring = true;
        for (int i = 0; i < count; i++)
        {
            fixture.Stop.ThrowIfCancellationRequested();
            bool image = (i + (fixture.Phase == 2 ? 1 : 0)) % 2 != 0;
            await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + (image ? fixture.ImageName : fixture.Name), Exact = true }).ClickAsync();
            await Fill("#v8-volume-password", pass);
            await page.Locator(image ? "#v8-owner-image-preview" : "#v8-owner-text-preview").ClickAsync();
            if (image)
            {
                await page.Locator("#v8-owner-preview-image").WaitForAsync(new() { State = WaitForSelectorState.Visible, Timeout = 60000 });
                var rgba = await page.Locator("#v8-owner-preview-image").EvaluateAsync<int[]>(
                    "c => [c.width,c.height,...c.getContext('2d').getImageData(300,300,1,1).data]");
                Assert.Equal(6, rgba.Length);
                Assert.Equal(601, rgba[0]); Assert.Equal(601, rgba[1]);
                Assert.InRange(rgba[2], 238, 242); Assert.InRange(rgba[3], 18, 22);
                Assert.InRange(rgba[4], 78, 82); Assert.Equal(255, rgba[5]);
                imageCount++;
            }
            else
            {
                await page.Locator("#v8-owner-preview-text").WaitForAsync(new() { Timeout = 60000 });
                byte[] previewBytes = Encoding.UTF8.GetBytes(await page.Locator("#v8-owner-preview-text").TextContentAsync() ?? throw new InvalidDataException());
                try { Assert.Equal(fixture.Oracle, previewBytes); }
                finally { CryptographicOperations.ZeroMemory(previewBytes); }
                textCount++;
            }
            await page.GetByRole(AriaRole.Button, new() { Name = "プレビューを閉じる", Exact = true }).ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-preview-text")).ToHaveCountAsync(0);
            await Assertions.Expect(page.Locator("#v8-owner-preview-image")).ToHaveCountAsync(0);
            await Assertions.Expect(page.Locator("#v8-owner-text-preview")).ToHaveCountAsync(0);
        }
        measuring = false;
        elapsed.Stop();
        double heapAfter = await page.EvaluateAsync<double>("() => performance.memory?.usedJSHeapSize ?? -1");
        Assert.Equal(count, textCount + imageCount);
        Assert.Equal(0, previewDownloads);
        Assert.Equal(writeStart, Volatile.Read(ref writes));
        Assert.Equal(rateStart, Volatile.Read(ref limited));
        Assert.Equal(revisionBefore, await page.Locator("#v8-owner-revision").TextContentAsync());
        Console.WriteLine($"V8_R296_BROWSER_ACTUAL_PREVIEW_CYCLES PHASE={fixture.Phase} TEXT={textCount} PHOTO={imageCount} ELAPSED_MS={elapsed.ElapsedMilliseconds} CHUNK_REQUESTS={Volatile.Read(ref chunks)-chunkStart} JS_HEAP_BEFORE={heapBefore} JS_HEAP_AFTER={heapAfter} DOM_CLEARED_EACH_CLOSE NO_WRITES NO_DOWNLOADS NO_RATE_REJECTIONS REVISION_UNCHANGED");
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        var download = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-owner-download").ClickAsync(),
            new() { Timeout = 60000 });
        Assert.Equal(fixture.Name, download.SuggestedFilename);
        string downloadPath = await download.PathAsync();
        byte[] downloaded = await File.ReadAllBytesAsync(downloadPath, fixture.Stop);
        try
        {
            Assert.Equal(fixture.Oracle, downloaded);
            Console.WriteLine($"V8_NORMAL_BROWSER_EXPLICIT_DOWNLOAD_SHA {Convert.ToHexString(SHA256.HashData(downloaded))} PHASE={fixture.Phase} BYTES={downloaded.Length}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(downloaded);
            await download.DeleteAsync();
        }
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-native-save").ClickAsync();
        await page.GetByText("保存しました。保存先から読み戻したSHA-256も一致しました。", new() { Exact = true })
            .WaitForAsync(new() { Timeout = 60000 });
        var native = await page.EvaluateAsync<string>("async () => { const root = await navigator.storage.getDirectory(); const handle = await root.getFileHandle('v8-export-fixture.bin'); const bytes = await (await handle.getFile()).arrayBuffer(); try { return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), v => v.toString(16).padStart(2,'0')).join('').toUpperCase(); } finally { new Uint8Array(bytes).fill(0); await root.removeEntry('v8-export-fixture.bin'); } }");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(fixture.Oracle)), native);
        Console.WriteLine($"V8_NORMAL_BROWSER_EXPLICIT_NATIVE_SINK_SHA {native} PHASE={fixture.Phase} SYNTHETIC_PICKER");
        if (fixture.Phase == 0)
        {
            const string folder = "browser-fixture-folder", renamed = "browser-fixture-renamed";
            async Task Operate(string selector, string? source, string? destination)
            {
                if (source is not null)
                    await page.GetByRole(AriaRole.Button, new() { Name = "操作対象: " + source, Exact = true }).ClickAsync();
                if (destination is not null) await Fill("#v8-owner-destination", destination);
                await Fill("#v8-volume-password", pass);
                await Fill("#v8-owner-communication-password", Encoding.UTF8.GetString(fixture.CommunicationPassword));
                await page.Locator(selector).ClickAsync();
                await page.Locator("#v8-owner-operation-prepared").WaitForAsync(new() { Timeout = 60000 });
                await page.Locator("#v8-owner-operation-confirm").ClickAsync();
                await page.GetByText("操作を確定しました。解除して最新の署名済み一覧を確認してください。", new() { Exact = true })
                    .WaitForAsync(new() { Timeout = 60000 });
                await Fill("#v8-volume-password", pass);
                await page.Locator("#v8-owner-unlock").ClickAsync();
                await page.Locator("#v8-owner-namespace").WaitForAsync(new() { Timeout = 60000 });
            }
            await Operate("#v8-owner-mkdir", null, folder);
            Assert.True(await page.GetByText("フォルダ: " + folder, new() { Exact = true }).IsVisibleAsync());
            await Operate("#v8-owner-move", fixture.Name, folder + "/" + fixture.Name);
            Assert.True(await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + folder + "/" + fixture.Name, Exact = true }).IsVisibleAsync());
            await Operate("#v8-owner-move", folder, renamed);
            Assert.True(await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + renamed + "/" + fixture.Name, Exact = true }).IsVisibleAsync());
            await Operate("#v8-owner-move", renamed + "/" + fixture.Name, fixture.Name);
            await Operate("#v8-owner-remove", renamed, null);
            Assert.True(await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true }).IsVisibleAsync());
            Assert.Equal(0, await page.GetByText("フォルダ: " + renamed, new() { Exact = true }).CountAsync());
            Console.WriteLine("V8_NORMAL_BROWSER_NAMESPACE_MUTATIONS PHASE=0 MKDIR_FILE_MOVE_DIRECTORY_MOVE_FILE_RETURN_EMPTY_UNLINK");
            for (int generation = 1; generation <= 3; generation++)
            {
                if (generation > 1)
                    await page.GetByRole(AriaRole.Button, new() { Name = "操作対象: " + BrowserUploadName, Exact = true }).ClickAsync();
                byte[] data = BrowserUploadOracle(generation);
                try
                {
                    await page.Locator("#v8-owner-upload").SetInputFilesAsync(new FilePayload
                    { Name = BrowserUploadName, MimeType = "application/octet-stream", Buffer = data });
                    await Fill("#v8-volume-password", pass);
                    await Fill("#v8-owner-upload-signing-password", Encoding.UTF8.GetString(fixture.CommunicationPassword));
                    int writesBefore = Volatile.Read(ref writes);
                    await page.Locator(generation == 1 ? "#v8-owner-upload-root" : "#v8-owner-upload-replace").ClickAsync();
                    await page.Locator("#v8-owner-upload-prepared").WaitForAsync(new() { Timeout = 60000 });
                    Assert.Contains("/ G" + generation + " /", await page.Locator("#v8-owner-upload-prepared").TextContentAsync());
                    Assert.Equal(writesBefore, Volatile.Read(ref writes));
                    await page.Locator("#v8-owner-upload-confirm").ClickAsync();
                    await page.GetByText("ファイルの保存を確定しました。解除して最新の署名済み一覧を確認してください。", new() { Exact = true })
                        .WaitForAsync(new() { Timeout = 60000 });
                    await Fill("#v8-volume-password", pass);
                    await page.Locator("#v8-owner-unlock").ClickAsync();
                    await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + BrowserUploadName, Exact = true }).WaitForAsync(new() { Timeout = 60000 });
                    await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + BrowserUploadName, Exact = true }).ClickAsync();
                    await Fill("#v8-volume-password", pass);
                    var uploaded = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-owner-download").ClickAsync(), new() { Timeout = 60000 });
                    var bytes = await File.ReadAllBytesAsync(await uploaded.PathAsync(), fixture.Stop);
                    try { Assert.Equal(data, bytes); }
                    finally { CryptographicOperations.ZeroMemory(bytes); await uploaded.DeleteAsync(); }
                    Console.WriteLine($"V8_NORMAL_BROWSER_UPLOAD_G{generation}_SHA {Convert.ToHexString(SHA256.HashData(data))} BYTES={data.Length}");
                }
                finally { CryptographicOperations.ZeroMemory(data); }
            }
        }
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        await page.Locator("#v8-owner-preview-text").WaitForAsync(new() { State = WaitForSelectorState.Detached });
        Assert.Equal(0, await page.Locator("#v8-owner-namespace").CountAsync());

        // Independent receiver account and slot password through ordinary
        // login. No imported token or browser storage key, real stock routes.
        await page.GetByRole(AriaRole.Link, new() { Name = "ログイン", Exact = true }).First.ClickAsync();
        await page.WaitForURLAsync("**/login");
        await page.Locator("form input").Nth(0).FillAsync(fixture.ReceiverName);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(fixture.LoginPassword);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-owner");
        await page.GetByRole(AriaRole.Link, new() { Name = "V8 受領ボリューム", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-received");
        await Fill("#v8-received-deployment", fixture.Deployment.ToString("D"));
        await Fill("#v8-received-self-id", fixture.ReceiverPin.UserId);
        await Fill("#v8-received-self-pin", fixture.ReceiverPin.Fingerprint);
        await page.Locator("#v8-received-connect").ClickAsync();
        await page.Locator("#v8-received-self-confirmed").WaitForAsync(new() { Timeout = 60000 });
        await page.GetByRole(AriaRole.Button, new() { Name = fixture.SlotId.ToString("D"), Exact = true }).ClickAsync();
        await page.Locator("#v8-received-volumes").GetByRole(AriaRole.Button, new() { Name = fixture.Volume.ToString("D"), Exact = true }).ClickAsync();
        await Fill("#v8-received-owner-card", JsonSerializer.Serialize(fixture.OwnerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
        await Fill("#v8-received-owner-id", fixture.OwnerPin.UserId);
        await Fill("#v8-received-owner-pin", new string('0', 64));
        string slotPass = Encoding.UTF8.GetString(fixture.SlotPassword);
        await Fill("#v8-received-slot-password", slotPass);
        await page.Locator("#v8-received-unlock").ClickAsync();
        await page.Locator("#v8-received-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, await page.Locator("#v8-received-namespace").CountAsync());
        await Fill("#v8-received-owner-pin", fixture.OwnerPin.Fingerprint);
        await Fill("#v8-received-slot-password", slotPass + "-wrong");
        await page.Locator("#v8-received-unlock").ClickAsync();
        await page.Locator("#v8-received-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, await page.Locator("#v8-received-namespace").CountAsync());
        await Fill("#v8-received-slot-password", slotPass);
        await page.Locator("#v8-received-unlock").ClickAsync();
        await page.Locator("#v8-received-namespace").GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true })
            .WaitForAsync(new() { Timeout = 60000 });
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.Name, Exact = true }).ClickAsync();
        await Fill("#v8-received-slot-password", slotPass);
        await page.Locator("#v8-received-preview").ClickAsync();
        await page.Locator("#v8-received-preview-text").WaitForAsync(new() { Timeout = 60000 });
        byte[] received = Encoding.UTF8.GetBytes(await page.Locator("#v8-received-preview-text").TextContentAsync() ?? throw new InvalidDataException());
        try
        {
            Assert.Equal(fixture.Oracle, received);
            Console.WriteLine($"V8_NORMAL_BROWSER_RECEIVED_STOCK_TEXT_SHA {Convert.ToHexString(SHA256.HashData(received))} PHASE={fixture.Phase} BYTES={received.Length} WRONG_PIN_SLOT_REFUSED");
        }
        finally { CryptographicOperations.ZeroMemory(received); }
        await Fill("#v8-received-slot-password", slotPass);
        var receivedDownload = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-received-download").ClickAsync(),
            new() { Timeout = 60000 });
        Assert.Equal(fixture.Name, receivedDownload.SuggestedFilename);
        byte[] receivedBytes = await File.ReadAllBytesAsync(await receivedDownload.PathAsync(), fixture.Stop);
        try
        {
            Assert.Equal(fixture.Oracle, receivedBytes);
            Console.WriteLine($"V8_NORMAL_BROWSER_RECEIVED_DOWNLOAD_SHA {Convert.ToHexString(SHA256.HashData(receivedBytes))} PHASE={fixture.Phase} BYTES={receivedBytes.Length}");
        }
        finally { CryptographicOperations.ZeroMemory(receivedBytes); await receivedDownload.DeleteAsync(); }
        await Fill("#v8-received-slot-password", slotPass);
        await page.Locator("#v8-received-native-save").ClickAsync();
        await page.GetByText("保存しました。保存先から読み戻したSHA-256も一致しました。", new() { Exact = true })
            .WaitForAsync(new() { Timeout = 60000 });
        string receivedNative = await page.EvaluateAsync<string>("async () => { const root = await navigator.storage.getDirectory(); const handle = await root.getFileHandle('v8-export-fixture.bin'); const bytes = await (await handle.getFile()).arrayBuffer(); try { return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), v => v.toString(16).padStart(2,'0')).join('').toUpperCase(); } finally { new Uint8Array(bytes).fill(0); await root.removeEntry('v8-export-fixture.bin'); } }");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(fixture.Oracle)), receivedNative);
        Console.WriteLine($"V8_NORMAL_BROWSER_RECEIVED_NATIVE_SINK_SHA {receivedNative} PHASE={fixture.Phase} SYNTHETIC_PICKER");
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fixture.ImageName, Exact = true }).ClickAsync();
        await page.GetByRole(AriaRole.Heading, new() { Name = "受領ファイル: " + fixture.ImageName, Exact = true }).WaitForAsync();
        await Fill("#v8-received-slot-password", slotPass);
        await page.Locator("#v8-received-image-preview").ClickAsync();
        await page.Locator("#v8-received-preview-image:visible, #v8-received-error:visible").First.WaitForAsync(new() { Timeout = 60000 });
        Assert.False(await page.Locator("#v8-received-error").IsVisibleAsync(),
            await page.Locator("#v8-received-error").CountAsync() > 0 ? await page.Locator("#v8-received-error").InnerTextAsync() : "Unexpected recipient preview error.");
        Assert.True(await page.Locator("#v8-received-preview-image").IsVisibleAsync());
        var receivedPixels = await page.Locator("#v8-received-preview-image").EvaluateAsync<int[]>(
            "c => [c.width,c.height,...c.getContext('2d').getImageData(300,300,1,1).data]");
        Assert.Equal(6, receivedPixels.Length);
        Assert.Equal(601, receivedPixels[0]); Assert.Equal(601, receivedPixels[1]);
        Assert.InRange(receivedPixels[2], 238, 242); Assert.InRange(receivedPixels[3], 18, 22);
        Assert.InRange(receivedPixels[4], 78, 82); Assert.Equal(255, receivedPixels[5]);
        Console.WriteLine($"V8_NORMAL_BROWSER_RECEIVED_PHOTO_CANVAS 601x601 PHASE={fixture.Phase} PIXEL_VERIFIED");
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + BrowserUploadName, Exact = true }).ClickAsync();
        await Fill("#v8-received-slot-password", slotPass);
        var streamed = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-received-download").ClickAsync(), new() { Timeout = 60000 });
        byte[] streamedBytes = await File.ReadAllBytesAsync(await streamed.PathAsync(), fixture.Stop);
        try
        {
            Assert.Equal(BrowserUploadOracle(3), streamedBytes);
            Console.WriteLine($"V8_NORMAL_BROWSER_UPLOAD_RECEIVER_G3_SHA {Convert.ToHexString(SHA256.HashData(streamedBytes))} PHASE={fixture.Phase} BYTES={streamedBytes.Length}");
        }
        finally { CryptographicOperations.ZeroMemory(streamedBytes); await streamed.DeleteAsync(); }
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        await page.Locator("#v8-received-preview-text").WaitForAsync(new() { State = WaitForSelectorState.Detached });
        Assert.Equal(0, await page.Locator("#v8-received-namespace").CountAsync());
        Assert.Equal(0, Volatile.Read(ref limited));
        Assert.Equal(0, Volatile.Read(ref setupProbes));
        Console.WriteLine($"V8_BROWSER_STOCK_NO_RATE_REJECTIONS PHASE={fixture.Phase}");
        fixture.Stop.ThrowIfCancellationRequested();
    }
}
