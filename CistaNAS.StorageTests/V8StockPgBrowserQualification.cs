#if CISTANAS_PG_BROWSER_QA
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Playwright;

namespace CistaNAS.StorageTests;

/// <summary>Test-only Chromium driver against the real prepared PostgreSQL/SeaweedFS
/// stock program. No route interception, imported tokens, mock picker, or browser storage seeding.</summary>
internal static class V8StockPgBrowserQualification
{
    internal const string FileName = "browser-production-path.txt";
    internal static readonly byte[] Oracle = Encoding.UTF8.GetBytes("通常HTTPS経路のファイル共有を検証します。\n" + new string('q', 2033));
    internal const string PhotoName = "browser-production-photo.png";
    // Synthetic 2x2 opaque RGBA: red, green, blue, white.
    internal static readonly byte[] PhotoOracle = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEklEQVR4nGP4z8DwHwyBNBgAAEnICff5q7YNAAAAAElFTkSuQmCC");
    internal static bool IncludesPhoto => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RECIPIENT_TWO_CONTEXTS") != "1"
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RECIPIENT_REVOKE") != "1"
        && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT"));
    internal const string SlotPassword = "synthetic browser-only receive slot 51!";
    internal static async Task<(Guid VolumeId, Guid SlotId)> RunAsync(Uri origin, string certificateSpkiSha256,
        Guid deployment, V8ContactIdentityCard ownerCard, string ownerLogin, byte[] ownerCommunication, byte[] ownerPassword,
        V8ContactIdentityCard receiverCard, string receiverLogin, byte[] receiverCommunication, CancellationToken ct)
    {
        Assert.Equal("https", origin.Scheme);
        Assert.Equal("127.0.0.1", origin.Host);
        using var playwright = await Playwright.CreateAsync();
        // Only the disposable generated fixture certificate's SPKI is trusted.
        await using var browser = await playwright.Chromium.LaunchAsync(new()
        {
            Headless = true,
            Args = [$"--ignore-certificate-errors-spki-list={certificateSpkiSha256}"],
        });
        const int timeout = 60000;
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        async Task Login(IPage page, string account, string secret)
        {
            ct.ThrowIfCancellationRequested();
            var navigation = await page.GotoAsync(new Uri(origin, "/login").AbsoluteUri);
            Assert.NotNull(navigation);
            Assert.Equal(200, navigation.Status);
            Assert.Equal(origin.GetLeftPart(UriPartial.Authority), new Uri(page.Url).GetLeftPart(UriPartial.Authority));
            await page.Locator("form input").Nth(0).WaitForAsync(new() { Timeout = timeout });
            await page.Locator("form input").Nth(0).FillAsync(account);
            await page.Locator("form input").Nth(0).PressAsync("Tab");
            await page.Locator("form input[type=password]").FillAsync(secret);
            await page.Locator("form input[type=password]").PressAsync("Tab");
            await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
            await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
            // The ordinary Home entry must also choose V8, not the legacy list.
            await page.GetByRole(AriaRole.Link, new() { Name = "Home", Exact = true }).ClickAsync();
            var entry = page.Locator("#home-volume-entry");
            await Assertions.Expect(entry).ToHaveAttributeAsync("href", "v8-owner", new() { Timeout = timeout });
            await entry.ClickAsync();
            await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        }
        async Task Fill(IPage page, string selector, string value)
        {
            ct.ThrowIfCancellationRequested();
            await page.Locator(selector).FillAsync(value);
            await page.Locator(selector).PressAsync("Tab");
        }
        static Guid Identified(string? shown)
        {
            var match = Regex.Match(shown ?? "", "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
            Assert.True(match.Success); return Guid.Parse(match.Value);
        }
        Guid slot;
        await using (var receiverContext = await browser.NewContextAsync())
        {
            var page = await receiverContext.NewPageAsync();
            await Login(page, receiverCard.UserId, receiverLogin);
            await page.GetByRole(AriaRole.Link, new() { Name = "V8 受信スロット", Exact = true }).ClickAsync();
            await page.WaitForURLAsync("**/v8-slots", new() { Timeout = timeout });
            await Fill(page, "#v8-slots-deployment", deployment.ToString("D"));
            await Fill(page, "#v8-slots-self-id", receiverCard.UserId);
            await Fill(page, "#v8-slots-self-pin", receiverCard.Fingerprint);
            await page.Locator("#v8-slots-connect").ClickAsync();
            await page.Locator("#v8-slots-confirmed").WaitForAsync(new() { Timeout = timeout });
            await Fill(page, "#v8-slots-owner-card", JsonSerializer.Serialize(ownerCard, json));
            await Fill(page, "#v8-slots-owner-id", ownerCard.UserId);
            await Fill(page, "#v8-slots-owner-pin", ownerCard.Fingerprint);
            await page.Locator("#v8-slots-add-owner").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-slots-owners")).ToContainTextAsync(ownerCard.Fingerprint, new() { Timeout = timeout });
            await Fill(page, "#v8-slots-max", "1");
            await Fill(page, "#v8-slots-pass", SlotPassword);
            await Fill(page, "#v8-slots-repeat", SlotPassword);
            await Fill(page, "#v8-slots-comm", Encoding.UTF8.GetString(receiverCommunication));
            await page.Locator("#v8-slots-prepare").ClickAsync();
            await page.Locator("#v8-slots-prepared").WaitForAsync(new() { Timeout = timeout });
            slot = Identified(await page.Locator("#v8-slots-prepared").TextContentAsync());
            await page.Locator("#v8-slots-submit").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-slots-list")).ToContainTextAsync(slot.ToString("D"), new() { Timeout = timeout });
        } // Receiver has no online browser while the owner creates and shares.
        Guid volume;
        await using (var ownerContext = await browser.NewContextAsync())
        {
            var page = await ownerContext.NewPageAsync();
            int writes = 0, rateLimited = 0;
            page.Request += (_, request) =>
            {
                if (request.Method is "PUT" or "POST" && new Uri(request.Url).AbsolutePath.StartsWith("/api/v8/", StringComparison.Ordinal))
                    Interlocked.Increment(ref writes);
            };
            page.Response += (_, response) => { if (response.Status == 429) Interlocked.Increment(ref rateLimited); };
            await Login(page, ownerCard.UserId, ownerLogin);
            await Fill(page, "#v8-deployment", deployment.ToString("D"));
            await Fill(page, "#v8-owner-id", ownerCard.UserId);
            await Fill(page, "#v8-owner-fingerprint", ownerCard.Fingerprint);
            await page.Locator("#v8-owner-connect").ClickAsync();
            await page.Locator("#v8-owner-confirmed").WaitForAsync(new() { Timeout = timeout });
            string pass = Encoding.UTF8.GetString(ownerPassword), signing = Encoding.UTF8.GetString(ownerCommunication);
            await Fill(page, "#v8-create-password", pass);
            await Fill(page, "#v8-create-repeat", pass);
            await Fill(page, "#v8-create-communication", signing);
            await page.Locator("#v8-create-prepare").ClickAsync();
            await page.Locator("#v8-create-prepared").WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(0, Volatile.Read(ref writes));
            volume = Identified(await page.Locator("#v8-create-prepared").TextContentAsync());
            await page.Locator("#v8-create-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-create-status")).ToContainTextAsync("読み戻しを確認", new() { Timeout = timeout });
            await Fill(page, "#v8-volume-password", pass);
            await page.Locator("#v8-owner-unlock").ClickAsync();
            // An empty signed namespace has an attached but zero-height UL.
            // Require the *visible* verified initial revision and exact empty
            // list before starting a real upload; do not wait for empty geometry.
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 0", new() { Timeout = timeout });
            await page.Locator("#v8-owner-namespace").WaitForAsync(new() { State = WaitForSelectorState.Attached, Timeout = timeout });
            Assert.Equal(0, await page.Locator("#v8-owner-namespace li").CountAsync());
            await page.Locator("#v8-owner-upload").WaitForAsync(new() { Timeout = timeout });
            await page.Locator("#v8-owner-upload").SetInputFilesAsync(new FilePayload
            { Name = FileName, MimeType = "text/plain", Buffer = Oracle });
            await Fill(page, "#v8-volume-password", pass);
            await Fill(page, "#v8-owner-upload-signing-password", signing);
            int beforeSave = Volatile.Read(ref writes);
            await page.Locator("#v8-owner-upload-root").ClickAsync();
            await page.Locator("#v8-owner-upload-prepared").WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(beforeSave, Volatile.Read(ref writes));
            await page.Locator("#v8-owner-upload-confirm").ClickAsync();
            await page.GetByText("ファイルの保存を確定しました。解除して最新の署名済み一覧を確認してください。", new() { Exact = true })
                .WaitForAsync(new() { Timeout = timeout });
            if (IncludesPhoto)
            {
                // Actual second file through the ordinary upload picker, not
                // API seeding. Preserve the existing text file and share.
                await Fill(page, "#v8-volume-password", pass);
                await page.Locator("#v8-owner-unlock").ClickAsync();
                await Assertions.Expect(page.Locator("#v8-owner-namespace")).ToContainTextAsync(FileName, new() { Timeout = timeout });
                await page.Locator("#v8-owner-upload").WaitForAsync(new() { Timeout = timeout });
                await page.Locator("#v8-owner-upload").SetInputFilesAsync(new FilePayload
                    { Name = PhotoName, MimeType = "image/png", Buffer = PhotoOracle });
                await Fill(page, "#v8-volume-password", pass);
                await Fill(page, "#v8-owner-upload-signing-password", signing);
                int beforePhoto = Volatile.Read(ref writes);
                await page.Locator("#v8-owner-upload-root").ClickAsync();
                await Assertions.Expect(page.Locator("#v8-owner-upload-prepared")).ToContainTextAsync(PhotoName, new() { Timeout = timeout });
                Assert.Equal(beforePhoto, Volatile.Read(ref writes));
                await page.Locator("#v8-owner-upload-confirm").ClickAsync();
                await page.GetByText("ファイルの保存を確定しました。解除して最新の署名済み一覧を確認してください。", new() { Exact = true })
                    .WaitForAsync(new() { Timeout = timeout });
            }
            await Fill(page, "#v8-share-slot", slot.ToString("D"));
            await Fill(page, "#v8-share-recipient", receiverCard.UserId);
            await Fill(page, "#v8-share-fingerprint", receiverCard.Fingerprint);
            await page.Locator("#v8-share-verify").ClickAsync();
            await page.Locator("#v8-share-target-confirmed").WaitForAsync(new() { Timeout = timeout });
            await Fill(page, "#v8-share-password", pass);
            await Fill(page, "#v8-share-communication", signing);
            int beforeShare = Volatile.Read(ref writes);
            await page.Locator("#v8-share-prepare").ClickAsync();
            await page.Locator("#v8-share-prepared").WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(beforeShare, Volatile.Read(ref writes));
            await page.Locator("#v8-share-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-share-status")).ToContainTextAsync("共有を送信", new() { Timeout = timeout });
            Assert.Equal(0, Volatile.Read(ref rateLimited));
        }
        async Task OpenRecipient(IPage page)
        {
            await Login(page, receiverCard.UserId, receiverLogin);
            await page.GetByRole(AriaRole.Link, new() { Name = "V8 受領ボリューム", Exact = true }).ClickAsync();
            await page.WaitForURLAsync("**/v8-received", new() { Timeout = timeout });
            await Fill(page, "#v8-received-deployment", deployment.ToString("D"));
            await Fill(page, "#v8-received-self-id", receiverCard.UserId);
            await Fill(page, "#v8-received-self-pin", receiverCard.Fingerprint);
            await page.Locator("#v8-received-connect").ClickAsync();
            await page.Locator("#v8-received-self-confirmed").WaitForAsync(new() { Timeout = timeout });
            await page.Locator("#v8-received-slots").GetByRole(AriaRole.Button, new() { Name = slot.ToString("D"), Exact = true }).ClickAsync();
            await page.Locator("#v8-received-volumes").GetByRole(AriaRole.Button, new() { Name = volume.ToString("D"), Exact = true }).ClickAsync();
            await Fill(page, "#v8-received-owner-card", JsonSerializer.Serialize(ownerCard, json));
            await Fill(page, "#v8-received-owner-id", ownerCard.UserId);
            await Fill(page, "#v8-received-owner-pin", ownerCard.Fingerprint);
            await Fill(page, "#v8-received-slot-password", SlotPassword);
            await page.Locator("#v8-received-unlock").ClickAsync();
            var file = page.Locator("#v8-received-namespace").GetByRole(AriaRole.Button, new() { Name = "ファイル: " + FileName, Exact = true });
            await file.WaitForAsync(new() { Timeout = timeout });
            await file.ClickAsync();
        }
        async Task ShowPreview(IPage page)
        {
            await Fill(page, "#v8-received-slot-password", SlotPassword);
            await page.Locator("#v8-received-preview").ClickAsync();
            await page.Locator("#v8-received-preview-text").WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(Encoding.UTF8.GetString(Oracle), await page.Locator("#v8-received-preview-text").TextContentAsync());
        }
        async Task<string> ReadRecipient(IPage page)
        {
            await ShowPreview(page);
            await Fill(page, "#v8-received-slot-password", SlotPassword);
            var download = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-received-download").ClickAsync(), new() { Timeout = timeout });
            Assert.Equal(FileName, download.SuggestedFilename);
            byte[] bytes = await File.ReadAllBytesAsync(await download.PathAsync(), ct);
            try { Assert.Equal(Oracle, bytes); return Convert.ToHexString(SHA256.HashData(bytes)); }
            finally { CryptographicOperations.ZeroMemory(bytes); await download.DeleteAsync(); }
        }
        await using (var reopened = await browser.NewContextAsync(new() { AcceptDownloads = true }))
        {
            var page = await reopened.NewPageAsync();
            await OpenRecipient(page);
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RECIPIENT_TWO_CONTEXTS") == "1")
            {
                Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                    && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                // No shared browser context, token injection, persisted login
                // or imported state. Each uses actual UI login and slot unlock.
                await using var second = await browser.NewContextAsync(new() { AcceptDownloads = true });
                var secondPage = await second.NewPageAsync();
                await OpenRecipient(secondPage);
                var expected = Convert.ToHexString(SHA256.HashData(Oracle));
                var parallel = await Task.WhenAll(ReadRecipient(page), ReadRecipient(secondPage));
                Assert.All(parallel, hash => Assert.Equal(expected, hash));
                // Export deliberately clears each RAM preview. Re-open both
                // previews before logout, so isolation checks live plaintext.
                await Task.WhenAll(ShowPreview(page), ShowPreview(secondPage));
                await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
                await page.Locator(".sidebar").GetByRole(AriaRole.Link, new() { Name = "ログイン", Exact = true }).WaitForAsync(new() { Timeout = timeout });
                await Assertions.Expect(page.Locator("#v8-received-preview-text")).ToHaveCountAsync(0);
                await Assertions.Expect(page.Locator("#v8-received-namespace")).ToHaveCountAsync(0);
                // A real logout must not clear the other browser's session
                // or preview. Read all bytes again through its ordinary UI.
                Assert.Equal(Encoding.UTF8.GetString(Oracle), await secondPage.Locator("#v8-received-preview-text").TextContentAsync());
                Assert.Equal(expected, await ReadRecipient(secondPage));
                Console.WriteLine($"V8_RISK_RECIPIENT_TWO_BROWSER ID=R-079 INDEPENDENT_UI_LOGINS PARALLEL_DOWNLOAD_G1 SHA={expected} ONE_LOGOUT_CLEARS_FIRST_SECOND_PREVIEW_AND_FULL_DOWNLOAD");
            }
            else
            {
                // Real recipient UI on the prepared PostgreSQL/SeaweedFS origin.
                // Repeatedly close the selected file (not just the text element),
                // reselect and unlock it. No route mock, injected token, rate
                // limit change, download or mutation during the measured cycle.
                int previewWrites = 0, previewChunks = 0, previewLimited = 0, previewDownloads = 0;
                bool measuring = true;
                page.Request += (_, request) =>
                {
                    if (!Volatile.Read(ref measuring)) return;
                    string path = new Uri(request.Url).AbsolutePath;
                    if (path.StartsWith("/api/v8/", StringComparison.Ordinal)
                        && request.Method is ("POST" or "PUT" or "PATCH" or "DELETE"))
                        Interlocked.Increment(ref previewWrites);
                    if (path.StartsWith("/api/v8/", StringComparison.Ordinal)
                        && path.Contains("/chunks/", StringComparison.Ordinal))
                        Interlocked.Increment(ref previewChunks);
                };
                page.Response += (_, response) => { if (Volatile.Read(ref measuring) && response.Status == 429) Interlocked.Increment(ref previewLimited); };
                page.Download += (_, _) => { if (Volatile.Read(ref measuring)) Interlocked.Increment(ref previewDownloads); };
                string? revision = await page.Locator("#v8-received-revision").TextContentAsync();
                Assert.False(string.IsNullOrWhiteSpace(revision));
                var selectedFile = page.Locator("#v8-received-namespace").GetByRole(AriaRole.Button,
                    new() { Name = "ファイル: " + FileName, Exact = true });
                var close = page.GetByRole(AriaRole.Button, new() { Name = "プレビューを閉じる", Exact = true });
                double heapBefore = await page.EvaluateAsync<double>("() => performance.memory?.usedJSHeapSize ?? -1");
                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                for (int i = 0; i < 100; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    // OpenRecipient selected the file for the first cycle.
                    if (i > 0) await selectedFile.ClickAsync(new() { Timeout = timeout });
                    await ShowPreview(page);
                    await Assertions.Expect(page.Locator("#v8-received-error")).ToHaveCountAsync(0);
                    await close.ClickAsync(new() { Timeout = timeout });
                    await Assertions.Expect(page.Locator("#v8-received-preview-text")).ToHaveCountAsync(0);
                    await Assertions.Expect(page.Locator("#v8-received-preview-image")).ToHaveCountAsync(0);
                    await Assertions.Expect(page.Locator("#v8-received-preview")).ToHaveCountAsync(0);
                    await Assertions.Expect(page.Locator("#v8-received-slot-password")).ToHaveValueAsync("");
                }
                Volatile.Write(ref measuring, false);
                elapsed.Stop();
                double heapAfter = await page.EvaluateAsync<double>("() => performance.memory?.usedJSHeapSize ?? -1");
                Assert.Equal(0, Volatile.Read(ref previewWrites));
                Assert.Equal(0, Volatile.Read(ref previewDownloads));
                Assert.Equal(0, Volatile.Read(ref previewLimited));
                Assert.True(Volatile.Read(ref previewChunks) > 0);
                Assert.Equal(revision, await page.Locator("#v8-received-revision").TextContentAsync());
                Console.WriteLine($"V8_R296_PG_BROWSER_RECIPIENT_ACTUAL_PREVIEW_CYCLES TEXT=100 ELAPSED_MS={elapsed.ElapsedMilliseconds} CHUNK_REQUESTS={Volatile.Read(ref previewChunks)} JS_HEAP_BEFORE={heapBefore} JS_HEAP_AFTER={heapAfter} DOM_CLEARED_EACH_CLOSE NO_WRITES NO_DOWNLOADS NO_RATE_REJECTIONS REVISION_UNCHANGED");
                // Original explicit download and independent pair verification remain.
                await selectedFile.ClickAsync(new() { Timeout = timeout });
                Assert.Equal(Convert.ToHexString(SHA256.HashData(Oracle)), await ReadRecipient(page));
                if (IncludesPhoto)
                {
                    var photo = page.Locator("#v8-received-namespace").GetByRole(AriaRole.Button,
                        new() { Name = "ファイル: " + PhotoName, Exact = true });
                    var canvas = page.Locator("#v8-received-preview-image");
                    Interlocked.Exchange(ref previewWrites, 0);
                    Interlocked.Exchange(ref previewChunks, 0);
                    Interlocked.Exchange(ref previewLimited, 0);
                    Interlocked.Exchange(ref previewDownloads, 0);
                    Volatile.Write(ref measuring, true);
                    var photoElapsed = System.Diagnostics.Stopwatch.StartNew();
                    for (int i = 0; i < 50; i++)
                    {
                        ct.ThrowIfCancellationRequested();
                        await photo.ClickAsync(new() { Timeout = timeout });
                        await Fill(page, "#v8-received-slot-password", SlotPassword);
                        await page.Locator("#v8-received-image-preview").ClickAsync();
                        await canvas.WaitForAsync(new() { State = WaitForSelectorState.Visible, Timeout = timeout });
                        Assert.Equal(2, await canvas.EvaluateAsync<int>("c => c.width"));
                        Assert.Equal(2, await canvas.EvaluateAsync<int>("c => c.height"));
                        Assert.Equal(new[] {255,0,0,255,0,255,0,255,0,0,255,255,255,255,255,255},
                            await canvas.EvaluateAsync<int[]>("c => Array.from(c.getContext('2d').getImageData(0,0,2,2).data)"));
                        await Assertions.Expect(page.Locator("#v8-received-error")).ToHaveCountAsync(0);
                        await close.ClickAsync(new() { Timeout = timeout });
                        await Assertions.Expect(canvas).ToHaveCountAsync(0);
                        await Assertions.Expect(page.Locator("#v8-received-preview-text")).ToHaveCountAsync(0);
                        await Assertions.Expect(page.Locator("#v8-received-image-preview")).ToHaveCountAsync(0);
                        await Assertions.Expect(page.Locator("#v8-received-slot-password")).ToHaveValueAsync("");
                    }
                    Volatile.Write(ref measuring, false);
                    photoElapsed.Stop();
                    Assert.Equal(0, Volatile.Read(ref previewWrites));
                    Assert.Equal(0, Volatile.Read(ref previewDownloads));
                    Assert.Equal(0, Volatile.Read(ref previewLimited));
                    Assert.True(Volatile.Read(ref previewChunks) > 0);
                    Assert.Equal(revision, await page.Locator("#v8-received-revision").TextContentAsync());
                    Console.WriteLine($"V8_R296_PG_BROWSER_RECIPIENT_ACTUAL_PHOTO_CYCLES PNG=50 PIXELS_EQUAL DOM_CLEARED_EACH_CLOSE ELAPSED_MS={photoElapsed.ElapsedMilliseconds} CHUNK_REQUESTS={Volatile.Read(ref previewChunks)} NO_WRITES NO_DOWNLOADS NO_RATE_REJECTIONS REVISION_UNCHANGED");
                    await photo.ClickAsync(new() { Timeout = timeout });
                    await Fill(page, "#v8-received-slot-password", SlotPassword);
                    var download = await page.RunAndWaitForDownloadAsync(() => page.Locator("#v8-received-download").ClickAsync(), new() { Timeout = timeout });
                    Assert.Equal(PhotoName, download.SuggestedFilename);
                    byte[] bytes = await File.ReadAllBytesAsync(await download.PathAsync(), ct);
                    try { Assert.Equal(PhotoOracle, bytes); }
                    finally { CryptographicOperations.ZeroMemory(bytes); await download.DeleteAsync(); }
                }
            }
        }
        Console.WriteLine($"V8_PG_BROWSER_STOCK CREATE_SLOT_OFFLINE_SHARE LOGIN_SIGNED_VOLUME_UPLOAD_RECEIVER_DOWNLOAD SHA={Convert.ToHexString(SHA256.HashData(Oracle))}");
        return (volume, slot);
    }

    internal static async Task RevokeAsync(Uri origin, string certificateSpkiSha256, Guid deployment,
        Guid volume, Guid slot, V8ContactIdentityCard ownerCard, V8ContactIdentityCard receiverCard,
        string receiverLogin, string slotPassword, CancellationToken ct)
    {
        Assert.Equal("https", origin.Scheme); Assert.Equal("127.0.0.1", origin.Host);
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new()
        { Headless = true, Args = [$"--ignore-certificate-errors-spki-list={certificateSpkiSha256}"] });
        await using var context = await browser.NewContextAsync();
        var page = await context.NewPageAsync();
        const int timeout = 60000;
        int deleteRequests = 0;
        string path = $"/api/v8/receiver-slots/{slot:D}/volumes/{volume:D}";
        bool IsDelete(IRequest request) => request.Method == "DELETE"
            && new Uri(request.Url).AbsolutePath == path && new Uri(request.Url).Query == "?epoch=1";
        page.Request += (_, request) => { if (IsDelete(request)) Interlocked.Increment(ref deleteRequests); };
        async Task Fill(string selector, string value)
        {
            ct.ThrowIfCancellationRequested();
            await page.Locator(selector).FillAsync(value);
            await page.Locator(selector).PressAsync("Tab");
        }
        var nav = await page.GotoAsync(new Uri(origin, "/login").AbsoluteUri);
        Assert.Equal(200, nav!.Status);
        await page.Locator("form input").Nth(0).WaitForAsync(new() { Timeout = timeout });
        await page.Locator("form input").Nth(0).FillAsync(receiverCard.UserId);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(receiverLogin);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        await page.GetByRole(AriaRole.Link, new() { Name = "V8 受領ボリューム", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-received", new() { Timeout = timeout });
        await Fill("#v8-received-deployment", deployment.ToString("D"));
        await Fill("#v8-received-self-id", receiverCard.UserId);
        await Fill("#v8-received-self-pin", receiverCard.Fingerprint);
        await page.Locator("#v8-received-connect").ClickAsync();
        await page.Locator("#v8-received-self-confirmed").WaitForAsync(new() { Timeout = timeout });
        await page.Locator("#v8-received-slots").GetByRole(AriaRole.Button, new() { Name = slot.ToString("D"), Exact = true }).ClickAsync();
        await page.Locator("#v8-received-volumes").GetByRole(AriaRole.Button, new() { Name = volume.ToString("D"), Exact = true }).ClickAsync();
        await Fill("#v8-received-owner-card", JsonSerializer.Serialize(ownerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
        await Fill("#v8-received-owner-id", ownerCard.UserId);
        await Fill("#v8-received-owner-pin", ownerCard.Fingerprint);
        await Fill("#v8-received-slot-password", slotPassword);
        await page.Locator("#v8-received-unlock").ClickAsync();
        var file = page.Locator("#v8-received-namespace").GetByRole(AriaRole.Button, new() { Name = "ファイル: " + FileName, Exact = true });
        await file.WaitForAsync(new() { Timeout = timeout }); await file.ClickAsync();
        await Fill("#v8-received-slot-password", slotPassword);
        await page.Locator("#v8-received-preview").ClickAsync();
        await page.Locator("#v8-received-preview-text").WaitForAsync(new() { Timeout = timeout });
        Assert.Equal(Encoding.UTF8.GetString(Oracle), await page.Locator("#v8-received-preview-text").TextContentAsync());
        await page.Locator("#v8-received-revoke-prepare").ClickAsync();
        await page.Locator("#v8-received-revoke-warning").WaitForAsync(new() { Timeout = timeout });
        Assert.Equal(0, Volatile.Read(ref deleteRequests));
        await page.GetByRole(AriaRole.Button, new() { Name = "キャンセル", Exact = true }).ClickAsync();
        Assert.Equal(0, await page.Locator("#v8-received-revoke-confirm").CountAsync());
        Assert.Equal(0, Volatile.Read(ref deleteRequests));
        await page.Locator("#v8-received-revoke-prepare").ClickAsync();
        var response = await page.RunAndWaitForResponseAsync(
            () => page.Locator("#v8-received-revoke-confirm").ClickAsync(),
            r => IsDelete(r.Request), new() { Timeout = timeout });
        Assert.Equal(204, response.Status);
        await Assertions.Expect(page.Locator("#v8-received-revoke-status")).ToContainTextAsync("受領共有を解除しました", new() { Timeout = timeout });
        Assert.Equal(1, Volatile.Read(ref deleteRequests));
        Assert.Equal(0, await page.Locator("#v8-received-preview-text").CountAsync());
        Assert.Equal(0, await page.Locator("#v8-received-namespace").CountAsync());
        Assert.Equal(0, await page.Locator("#v8-received-volumes").GetByRole(AriaRole.Button,
            new() { Name = volume.ToString("D"), Exact = true }).CountAsync());
        Console.WriteLine("V8_RISK_RECIPIENT_REVOKE_BROWSER CONFIRM_CANCEL_NO_DELETE CONFIRM_HTTP204 EXACT_ONE_DELETE PREVIEW_AND_NAMESPACE_CLEARED");
    }
}
#endif
