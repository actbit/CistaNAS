#if CISTANAS_PG_BROWSER_QA
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Playwright;

namespace CistaNAS.StorageTests;

/// <summary>Real browser on the mixed stock host. Default new volume is V8;
/// the existing V7 listing remains reachable without silently creating V7.</summary>
internal static class V8MixedStockBrowserQualification
{
    internal const string FileName = "mixed-browser-default.txt";
    internal const string OracleText = "V7とV8の共存で新規作成はV8です。";
    internal static readonly byte[] Oracle = Encoding.UTF8.GetBytes(OracleText);
    internal static bool RiskNamesRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_NAMES") == "1";
    private sealed record NameRisk(string Id, string Name, int Utf8Bytes, bool Accepted)
    {
        internal string Text => $"synthetic name boundary {Id} {(Accepted ? "accepted" : "rejected")}";
        internal byte[] Bytes => Encoding.UTF8.GetBytes(Text);
    }

    private static readonly NameRisk[] NameRisks =
    [
        new("R-052", "Foo.txt", 7, true), new("R-052", "foo.txt", 7, false),
        new("R-043", new string('a', 250) + ".txt", 254, true),
        new("R-044", new string('b', 251) + ".txt", 255, true),
        new("R-045", new string('c', 252) + ".txt", 256, false),
        new("R-046", new string('漢', 83) + "a.txt", 254, true),
        new("R-047", new string('字', 83) + "ab.txt", 255, true),
        new("R-048", new string('界', 84) + ".txt", 256, false),
        new("R-049", string.Concat(Enumerable.Repeat("😀", 62)) + "abc.txt", 255, true),
        new("R-050", "café.txt", 9, true),
        new("R-050", "café.txt".Normalize(NormalizationForm.FormD), 10, false)
    ];

    private static async Task ExerciseNameRisksAsync(IPage page, Func<string, string, Task> fill,
        string pass, string signing, Func<int> writes, CancellationToken ct)
    {
        int revision = 1;
        const int timeout = 60000;
        foreach (var item in NameRisks)
        {
            ct.ThrowIfCancellationRequested();
            Assert.Equal(item.Utf8Bytes, Encoding.UTF8.GetByteCount(item.Name));
            var upload = page.Locator("#v8-owner-upload");
            await upload.SetInputFilesAsync(new FilePayload { Name = item.Name, MimeType = "text/plain", Buffer = item.Bytes });
            Assert.Equal(item.Name, await upload.EvaluateAsync<string>("element => element.files[0].name"));
            await fill("#v8-volume-password", pass);
            await fill("#v8-owner-upload-signing-password", signing);
            int before = writes();
            await page.Locator("#v8-owner-upload-root").ClickAsync();
            if (!item.Accepted)
            {
                await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = timeout });
                await Assertions.Expect(page.Locator("#v8-owner-upload-prepared")).ToHaveCountAsync(0);
                Assert.Equal(before, writes());
                await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync(
                    $"確認済みリビジョン: {revision}", new() { Timeout = timeout });
                Console.WriteLine($"V8_RISK_NAME_UI ID={item.Id} BYTES={item.Utf8Bytes} REFUSED NO_WRITE UNCHANGED_REVISION={revision}");
                continue;
            }

            await page.Locator("#v8-owner-upload-prepared").WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(before, writes());
            // Record only route/status of synthetic V8 requests, never headers,
            // bodies, passwords, or tokens. Distinguish real refusal from a UI
            // timeout and preserve the exact case ID in the test failure.
            var responses = new System.Collections.Concurrent.ConcurrentQueue<string>();
            void ObserveRiskResponse(object? _, IResponse response)
            {
                string route = new Uri(response.Url).AbsolutePath;
                if (!route.StartsWith("/api/v8/", StringComparison.Ordinal)) return;
                route = Regex.Replace(route, "[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32}", ":id");
                responses.Enqueue($"{response.Request.Method} {route} {response.Status}");
            }
            page.Response += ObserveRiskResponse;
            var savedStatus = page.GetByText("ファイルの保存を確定しました。解除して最新の署名済み一覧を確認してください。", new() { Exact = true });
            var errorStatus = page.Locator("#v8-owner-error");
            try
            {
                await page.Locator("#v8-owner-upload-confirm").ClickAsync();
                await savedStatus.Or(errorStatus).First.WaitForAsync(new() { Timeout = timeout });
                if (!await savedStatus.IsVisibleAsync())
                    throw new InvalidDataException($"Risk {item.Id} confirmation refused: {await errorStatus.InnerTextAsync()}");
            }
            catch (Exception)
            {
                string visibleError = await errorStatus.IsVisibleAsync() ? await errorStatus.InnerTextAsync() : "no visible error";
                Console.WriteLine($"V8_RISK_NAME_DIAGNOSTIC ID={item.Id} BYTES={item.Utf8Bytes} UI={visibleError} RESPONSES={string.Join(' ', responses)}");
                throw;
            }
            finally { page.Response -= ObserveRiskResponse; }
            Assert.True(writes() > before);
            revision++;
            await fill("#v8-volume-password", pass);
            await page.Locator("#v8-owner-unlock").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync(
                $"確認済みリビジョン: {revision}", new() { Timeout = timeout });
            await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + item.Name, Exact = true }).ClickAsync();
            await fill("#v8-volume-password", pass);
            await page.Locator("#v8-owner-text-preview").ClickAsync();
            var preview = page.Locator("#v8-owner-preview-text");
            await preview.WaitForAsync(new() { Timeout = timeout });
            Assert.Equal(item.Text, await preview.TextContentAsync());
            Console.WriteLine($"V8_RISK_NAME_UI ID={item.Id} BYTES={item.Utf8Bytes} ACCEPTED FULL_SHA={Convert.ToHexString(SHA256.HashData(item.Bytes))}");
        }
        // The pre-existing ordinary browser file and each accepted component
        // must still be represented exactly, including the colliding name.
        Assert.Equal(8, revision);
        foreach (var item in NameRisks.Where(c => c.Accepted))
            await Assertions.Expect(page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + item.Name, Exact = true })).ToHaveCountAsync(1);
        foreach (var item in NameRisks.Where(c => !c.Accepted))
            await Assertions.Expect(page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + item.Name, Exact = true })).ToHaveCountAsync(0);
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + FileName, Exact = true }).ClickAsync();
        await fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-text-preview").ClickAsync();
        await Assertions.Expect(page.Locator("#v8-owner-preview-text")).ToHaveTextAsync(OracleText, new() { Timeout = timeout });
        Console.WriteLine("V8_RISK_NAME_UI OLD_FILE_UNCHANGED EXACT_EIGHT_ENTRIES");
    }

    internal static async Task VerifyRetainedNameRisksAsync(AppDbContext restored, IStorageProvider objects,
        V8VerifiedNamespace names, string owner, byte[] groupKey, CancellationToken ct)
    {
        Assert.Equal(8, names.Entries.Count);
        Assert.Equal(8, names.Entries.Select(e => e.FileScope!.File.FileId).Distinct().Count());
        foreach (var item in NameRisks.Where(c => c.Accepted))
        {
            var entry = Assert.Single(names.Entries, e => e.RelativePath == item.Name);
            var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
            Assert.Equal(1, scope.ContentGeneration);
            var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                .DescribeNamedOwnForAccountAsync(scope, owner, ct));
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, groupKey,
                descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(scope, layout, groupKey, async (request, dst, token) =>
            {
                byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), token));
                bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
            }, ct);
            byte[] expected = item.Bytes, read = new byte[item.Bytes.Length];
            Assert.Equal(expected.Length, reader.Length);
            int offset = 0;
            while (offset < read.Length)
            {
                int count = await reader.ReadAsync(offset, read.AsMemory(offset), ct);
                Assert.InRange(count, 1, read.Length - offset); offset += count;
            }
            Assert.Equal(expected, read);
            Console.WriteLine($"V8_RISK_NAME_RESTORED ID={item.Id} BYTES={item.Utf8Bytes} FULL_SHA={Convert.ToHexString(SHA256.HashData(read))}");
        }
        foreach (var item in NameRisks.Where(c => !c.Accepted))
        {
            Assert.DoesNotContain(names.Entries, e => e.RelativePath == item.Name);
            Console.WriteLine($"V8_RISK_NAME_RESTORED ID={item.Id} BYTES={item.Utf8Bytes} REJECTED_ABSENT");
        }
        Console.WriteLine("V8_RISK_NAME_RESTORED EXACT_EIGHT_DISTINCT_IDS");
    }

    internal static async Task<Guid> RunAsync(Uri origin, string spki, Guid deployment,
        V8ContactIdentityCard card, string login, byte[] volumePassword, byte[] phrase,
        string legacyVolume, CancellationToken ct)
    {
        Assert.Equal("https", origin.Scheme);
        Assert.Equal("127.0.0.1", origin.Host);
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new()
        {
            Headless = true,
            Args = [$"--ignore-certificate-errors-spki-list={spki}"],
        });
        await using var context = await browser.NewContextAsync();
        var page = await context.NewPageAsync();
        const int timeout = 60000;
        int legacyWrites = 0, signedWrites = 0, rateLimited = 0;
        page.Request += (_, request) =>
        {
            if (request.Method is not ("POST" or "PUT" or "DELETE" or "PATCH")) return;
            string path = new Uri(request.Url).AbsolutePath;
            if (path.StartsWith("/api/v1/volumes", StringComparison.Ordinal) ||
                path.StartsWith("/api/v7/groups", StringComparison.Ordinal) ||
                path.StartsWith("/api/v1/e2ee", StringComparison.Ordinal))
                Interlocked.Increment(ref legacyWrites);
            if (path.StartsWith("/api/v8/", StringComparison.Ordinal))
                Interlocked.Increment(ref signedWrites);
        };
        page.Response += (_, response) =>
        {
            if (response.Status == 429) Interlocked.Increment(ref rateLimited);
        };
        async Task Fill(string selector, string value)
        {
            ct.ThrowIfCancellationRequested();
            await page.Locator(selector).FillAsync(value);
            await page.Locator(selector).PressAsync("Tab");
        }
        var loginResponse = await page.GotoAsync(new Uri(origin, "/login").AbsoluteUri);
        Assert.Equal(200, loginResponse!.Status);
        await page.Locator("form input").Nth(0).WaitForAsync(new() { Timeout = timeout });
        await page.Locator("form input").Nth(0).FillAsync(card.UserId);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(login);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        var authResponse = await page.RunAndWaitForResponseAsync(
            () => page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync(),
            response => response.Request.Method == "POST" && new Uri(response.Url).AbsolutePath == "/api/v1/auth/login",
            new() { Timeout = timeout });
        Console.WriteLine($"V8_MIXED_BROWSER_LOGIN_HTTP={authResponse.Status}");
        Assert.Equal(200, authResponse.Status);
        await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        Assert.Equal(origin.GetLeftPart(UriPartial.Authority), new Uri(page.Url).GetLeftPart(UriPartial.Authority));
        await page.GetByRole(AriaRole.Link, new() { Name = "Home", Exact = true }).ClickAsync();
        var entry = page.Locator("#home-volume-entry");
        await Assertions.Expect(entry).ToHaveAttributeAsync("href", "v8-owner", new() { Timeout = timeout });
        await entry.ClickAsync();
        await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        // A mixed session must retain the ordinary legacy volume link.
        await page.GetByRole(AriaRole.Link, new() { Name = "ボリューム", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/volumes", new() { Timeout = timeout });
        var createV8 = page.GetByRole(AriaRole.Link, new() { Name = "V8 ボリュームを作成・管理", Exact = true });
        await createV8.WaitForAsync(new() { Timeout = timeout });
        await page.Locator("tbody tr").Filter(new() { HasText = legacyVolume }).WaitForAsync(new() { Timeout = timeout });
        await Assertions.Expect(page.Locator("#chkEncrypted")).ToHaveCountAsync(0);
        var legacyToggle = page.GetByRole(AriaRole.Button, new() { Name = "旧方式で作成（任意）", Exact = true });
        await legacyToggle.ClickAsync();
        await page.Locator("#chkEncrypted").WaitForAsync(new() { Timeout = timeout });
        await legacyToggle.ClickAsync();
        await Assertions.Expect(page.Locator("#chkEncrypted")).ToHaveCountAsync(0);
        Assert.Equal(0, Volatile.Read(ref legacyWrites));
        await createV8.ClickAsync();
        await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        await page.Locator("#v8-deployment").WaitForAsync(new() { Timeout = timeout });
        // The existing legacy V7 page may have its independent public-key
        // trust store. V8 must not create another persistent data store.
        var preV8Databases = await page.EvaluateAsync<string[]>("async () => (await indexedDB.databases()).map(d => d.name).sort()");
        await Fill("#v8-deployment", deployment.ToString("D"));
        await Fill("#v8-owner-id", card.UserId);
        await Fill("#v8-owner-fingerprint", card.Fingerprint);
        await page.Locator("#v8-owner-connect").ClickAsync();
        await page.Locator("#v8-owner-confirmed").WaitForAsync(new() { Timeout = timeout });
        string pass = Encoding.UTF8.GetString(volumePassword), signing = Encoding.UTF8.GetString(phrase);
        await Fill("#v8-create-password", pass);
        await Fill("#v8-create-repeat", pass);
        await Fill("#v8-create-communication", signing);
        var beforeCreate = Volatile.Read(ref signedWrites);
        await page.Locator("#v8-create-prepare").ClickAsync();
        await page.Locator("#v8-create-prepared").WaitForAsync(new() { Timeout = timeout });
        Assert.Equal(beforeCreate, Volatile.Read(ref signedWrites));
        var match = Regex.Match(await page.Locator("#v8-create-prepared").TextContentAsync() ?? "",
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
        Assert.True(match.Success);
        Guid id = Guid.Parse(match.Value);
        await page.Locator("#v8-create-confirm").ClickAsync();
        await Assertions.Expect(page.Locator("#v8-create-status")).ToContainTextAsync("読み戻しを確認", new() { Timeout = timeout });
        Assert.True(Volatile.Read(ref signedWrites) > beforeCreate);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 0", new() { Timeout = timeout });
        // Actual user file selection with a size one byte over the configured
        // initial-file limit. Nothing is read or reserved by preparation.
        var oversizedDir = Directory.CreateTempSubdirectory("v8-mixed-capacity-ui-");
        string oversizedPath = Path.Combine(oversizedDir.FullName, "oversized-synthetic.bin");
        try
        {
            await using (var oversized = File.Create(oversizedPath))
                oversized.SetLength(V8MixedStockProtocolQualification.PracticalMaxLength + 1);
            await page.Locator("#v8-owner-upload").SetInputFilesAsync(oversizedPath);
            await Fill("#v8-volume-password", pass);
            await Fill("#v8-owner-upload-signing-password", signing);
            int beforeOversized = Volatile.Read(ref signedWrites);
            await page.Locator("#v8-owner-upload-root").ClickAsync();
            long maxLength = V8MixedStockProtocolQualification.PracticalMaxLength;
            string expectedCapacity = FormattableString.Invariant(
                $"選択したファイルは {maxLength + 1:N0} バイトですが、新規1ファイルの上限は {maxLength:N0} バイトです（予約枠 残り {V8MixedStockProtocolQualification.PracticalRoots}/{V8MixedStockProtocolQualification.PracticalRoots} 件）。保存予約は開始していません。");
            await page.GetByText(expectedCapacity,
                new() { Exact = true }).WaitForAsync(new() { Timeout = timeout });
            await Assertions.Expect(page.Locator("#v8-owner-upload-prepared")).ToHaveCountAsync(0);
            Assert.Equal(beforeOversized, Volatile.Read(ref signedWrites));
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 0", new() { Timeout = timeout });
            Console.WriteLine("V8_MIXED_BROWSER_INITIAL_CAPACITY_HINT EXACT_BYTES_ROOTS NO_WRITE");
        }
        finally { oversizedDir.Delete(recursive: true); }
        await page.Locator("#v8-owner-upload").SetInputFilesAsync(new FilePayload
            { Name = FileName, MimeType = "text/plain", Buffer = Oracle });
        await Fill("#v8-volume-password", pass);
        await Fill("#v8-owner-upload-signing-password", signing);
        var beforeSave = Volatile.Read(ref signedWrites);
        await page.Locator("#v8-owner-upload-root").ClickAsync();
        await page.Locator("#v8-owner-upload-prepared").WaitForAsync(new() { Timeout = timeout });
        Assert.Equal(beforeSave, Volatile.Read(ref signedWrites));
        await page.Locator("#v8-owner-upload-confirm").ClickAsync();
        await page.GetByText("ファイルの保存を確定しました。解除して最新の署名済み一覧を確認してください。",
            new() { Exact = true }).WaitForAsync(new() { Timeout = timeout });
        Assert.True(Volatile.Read(ref signedWrites) > beforeSave);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 1", new() { Timeout = timeout });
        await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + FileName, Exact = true }).ClickAsync();
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-text-preview").ClickAsync();
        var preview = page.Locator("#v8-owner-preview-text");
        await preview.WaitForAsync(new() { Timeout = timeout });
        Assert.Equal(OracleText, await preview.TextContentAsync());
        if (RiskNamesRequested)
            await ExerciseNameRisksAsync(page, Fill, pass, signing, () => Volatile.Read(ref signedWrites), ct);

        // Actual same-origin browser state, not a mocked transport. Save a
        // nonsecret RAM limit and verify it is the only persistent settings
        // record, with strictly numeric fields (and the calculated validity
        // flag). Never output browser storage values, credentials or tokens.
        await page.GetByText("RAMプレビュー設定", new() { Exact = true }).ClickAsync();
        await Fill("#v8-text-limit", "8");
        await page.Locator("#v8-preview-limit-save").ClickAsync();
        await page.WaitForFunctionAsync("() => JSON.parse(localStorage.getItem('cista_v8_preview_limits') || '{}').TextKiB === 8",
            options: new PageWaitForFunctionOptions { Timeout = timeout });
        async Task VerifyOnlyNonsecretClientPreferencesAsync()
        {
            Assert.True(await page.EvaluateAsync<bool>("""
                () => {
                    if (sessionStorage.length !== 0 ||
                        Object.keys(localStorage).length !== 1 ||
                        localStorage.key(0) !== 'cista_v8_preview_limits') return false;
                    const settings = JSON.parse(localStorage.getItem('cista_v8_preview_limits'));
                    const numeric = ['ImageFileMiB','ImageDecodedMiB','TextKiB','TotalMiB'];
                    return numeric.every(k => Number.isInteger(settings[k])) &&
                        settings.TextKiB === 8 &&
                        Object.keys(settings).every(k => numeric.includes(k) || (k === 'IsValid' && settings[k] === true));
                }
                """), "Only the numeric preview preference may persist; no session storage.");
            var currentDatabases = await page.EvaluateAsync<string[]>("async () => (await indexedDB.databases()).map(d => d.name).sort()");
            Assert.True(preV8Databases.SequenceEqual(currentDatabases, StringComparer.Ordinal), "V8 must not create another IndexedDB database.");
        }
        await VerifyOnlyNonsecretClientPreferencesAsync();

        // Logout in this same tab before reauthenticating, so restarting WASM
        // cannot conceal retained keys or visible previews.
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        var signIn = page.Locator(".sidebar").GetByRole(AriaRole.Link, new() { Name = "ログイン", Exact = true });
        await signIn.WaitForAsync(new() { Timeout = timeout });
        await Assertions.Expect(preview).ToHaveCountAsync(0);
        await VerifyOnlyNonsecretClientPreferencesAsync();
        await signIn.ClickAsync();
        await page.WaitForURLAsync("**/login", new() { Timeout = timeout });
        await page.Locator("form input[type=password]").WaitForAsync(new() { Timeout = timeout });
        Assert.True(string.IsNullOrEmpty(await page.Locator("form input[type=password]").InputValueAsync()), "The login password must not be reused.");
        await page.Locator("form input").Nth(0).FillAsync(card.UserId);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(login);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        var reAuthResponse = await page.RunAndWaitForResponseAsync(
            () => page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync(),
            response => response.Request.Method == "POST" && new Uri(response.Url).AbsolutePath == "/api/v1/auth/login",
            new() { Timeout = timeout });
        Console.WriteLine($"V8_MIXED_BROWSER_RELOGIN_HTTP={reAuthResponse.Status}");
        Assert.Equal(200, reAuthResponse.Status);
        await page.WaitForURLAsync("**/v8-owner", new() { Timeout = timeout });
        await page.Locator("#v8-owner-fingerprint").WaitForAsync(new() { Timeout = timeout });
        Assert.True(string.IsNullOrEmpty(await page.Locator("#v8-owner-fingerprint").InputValueAsync()), "The independent fingerprint must be re-entered.");
        Assert.True(string.IsNullOrEmpty(await page.Locator("#v8-deployment").InputValueAsync()), "The deployment pin must not be reused.");
        await Assertions.Expect(page.Locator("#v8-volume-password")).ToHaveCountAsync(0);
        await Assertions.Expect(preview).ToHaveCountAsync(0);
        await page.GetByText("RAMプレビュー設定", new() { Exact = true }).ClickAsync();
        await Assertions.Expect(page.Locator("#v8-text-limit")).ToHaveValueAsync("8", new() { Timeout = timeout });
        await VerifyOnlyNonsecretClientPreferencesAsync();
        await page.ReloadAsync();
        await signIn.WaitForAsync(new() { Timeout = timeout });
        Assert.False(await page.Locator(".sidebar").GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).IsVisibleAsync());
        await Assertions.Expect(preview).ToHaveCountAsync(0);
        await VerifyOnlyNonsecretClientPreferencesAsync();
        Console.WriteLine("V8_MIXED_BROWSER_RAM_SESSION_LOGOUT_RELOGIN_RELOAD NO_PREVIEW_OR_PIN_REUSE ONLY_NUMERIC_PREFERENCES NO_NEW_INDEXEDDB");
        Assert.Equal(0, Volatile.Read(ref legacyWrites));
        Assert.Equal(0, Volatile.Read(ref rateLimited));
        Console.WriteLine("V8_MIXED_BROWSER_DEFAULT OLD_V7_VISIBLE LEGACY_CREATE_EXPLICIT SIGNED_V8_CREATE_UPLOAD_PREVIEW NO_LEGACY_WRITES");
        return id;
    }
}
#endif
