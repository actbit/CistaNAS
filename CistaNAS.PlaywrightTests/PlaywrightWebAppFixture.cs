using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

/// <summary>
/// Aspire AppHost を1回だけ起動し、Playwright (Chromium) と認証済みブラウザコンテキストを提供する Fixture。
/// 既存の AspireFixture（CistaNAS.Tests）と同じ AppHost 起動パターンだが、internal で参照できないため再実装。
/// xUnit の ICollectionFixture でコレクション内の全テストクラスで共有。
/// </summary>
public sealed class PlaywrightWebAppFixture : IAsyncLifetime
{
    private DistributedApplication? _app;
    private string _tempDataRoot = "";
    private IPlaywright? _playwright;

    public HttpClient Http { get; private set; } = null!;
    public string Token { get; private set; } = "";
    public IBrowser Browser { get; private set; } = null!;
    public string BaseUrl { get; private set; } = "";

    public const string Username = "admin";
    public const string Password = "initial-pw-1234";
    public static readonly Guid V8Deployment = Guid.Parse("eaa078f0-4b50-4321-96ea-acebe5e7ab13");

    public async Task InitializeAsync()
    {
        // テスト専用の一時ディレクトリ
        _tempDataRoot = Path.Combine(Path.GetTempPath(), $"cista-pw-{Guid.NewGuid():N}");

        var builder = await DistributedApplicationTestingBuilder.CreateAsync<Projects.CistaNAS_AppHost>();
        var proj = builder.Resources
            .OfType<ProjectResource>()
            .First(r => r.Name == "webfrontend");
        builder.CreateResourceBuilder(proj)
            .WithEnvironment("CistaNas__DataRoot", _tempDataRoot)
            .WithEnvironment("CistaNas__V8__EnrollmentEnabled", "true")
            .WithEnvironment("CistaNas__V8__ReceiverSlotManagementEnabled", "true")
            .WithEnvironment("CistaNas__V8__DeploymentId", V8Deployment.ToString("D"))
            // ブラウザ E2E は 1 アプリ・1 IP から UI ログイン＋API を連打するためレート制限を緩和
            // （本番既定は auth 10 / api 100 req/min のまま）
            .WithEnvironment("CistaNas__Auth__AuthRateLimitPerMinute", "100000")
            .WithEnvironment("CistaNas__Auth__ApiRateLimitPerMinute", "100000");

        _app = await builder.BuildAsync();
        await _app.StartAsync();

        // HTTPS エンドポイント（HTTP は HTTPS へリダイレクトされ Auth ヘッダーが剥がれる）
        var endpoint = _app.GetEndpoint("webfrontend", "https");
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
        };
        Http = new HttpClient(handler) { BaseAddress = endpoint };
        BaseUrl = endpoint.ToString().TrimEnd('/');

        // 初期管理者作成（既存なら 409 Conflict を許容）
        var setupResp = await Http.PostAsJsonAsync("/api/v1/auth/setup",
            new { username = Username, password = Password });
        Assert.True(setupResp.IsSuccessStatusCode || setupResp.StatusCode == HttpStatusCode.Conflict);

        // ログイン → JWT 取得
        var loginResp = await Http.PostAsJsonAsync("/api/v1/auth/login",
            new { username = Username, password = Password });
        Assert.True(loginResp.IsSuccessStatusCode,
            $"Login failed: {loginResp.StatusCode} - {await loginResp.Content.ReadAsStringAsync()}");
        var loginJson = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        Token = loginJson.GetProperty("accessToken").GetString()!;

        // Playwright / Chromium 起動（ヘッドレス）
        // --disable-popup-blocking: Blazor の JS interop 経由の window.open(<a click>) が
        // ユーザー操作文脈を失って popup blocker にブロックされるのを防ぐ（FileDownloadTests 用）
        _playwright = await Playwright.CreateAsync();
        Browser = await _playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
        {
            Headless = true,
            Args = new[] { "--disable-popup-blocking" },
        });
    }

    /// <summary>Use the real login form, then navigate within that WASM document.
    /// Authentication is RAM-only; tests may not prepopulate token storage.</summary>
    public async Task AuthenticateAndNavigateAsync(IPage page, string target)
    {
        await page.GotoAsync(BaseUrl + "/login");
        var username = page.Locator("form input").Nth(0);
        await username.WaitForAsync(new() { Timeout = 60000 });
        await username.FillAsync(Username); await username.PressAsync("Tab");
        var password = page.Locator("form input[type=password]");
        await password.FillAsync(Password); await password.PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/volumes", new() { Timeout = 60000 });
        await NavigateInSameSessionAsync(page, target);
    }

    public async Task NavigateInSameSessionAsync(IPage page, string target)
    {
        var url = new Uri(target);
        if (url.GetLeftPart(UriPartial.Authority) != new Uri(BaseUrl).GetLeftPart(UriPartial.Authority))
            throw new ArgumentException("The fixture navigation must stay on the same origin.");
        if (new Uri(page.Url).AbsoluteUri == url.AbsoluteUri) return;
        await page.EvaluateAsync("""
            path => {
                const link = document.createElement('a');
                link.href = path;
                document.body.appendChild(link);
                link.click();
                link.remove();
            }
            """, url.PathAndQuery + url.Fragment);
        await page.WaitForURLAsync(url.AbsoluteUri, new() { Timeout = 60000 });
    }

    /// <summary>未認証ブラウザコンテキスト（認証ガードのテスト用）。</summary>
    public Task<IBrowserContext> CreateAnonymousContextAsync()
        => Browser.NewContextAsync(new BrowserNewContextOptions { IgnoreHTTPSErrors = true });

    public async Task DisposeAsync()
    {
        if (Browser is not null) await Browser.CloseAsync();
        _playwright?.Dispose();
        Http?.Dispose();
        if (_app is not null) await _app.DisposeAsync();

        if (Directory.Exists(_tempDataRoot))
        {
            try { Directory.Delete(_tempDataRoot, true); }
            catch (IOException) { /* ベストエフォート */ }
        }
    }

    async Task IAsyncLifetime.DisposeAsync() => await DisposeAsync();
}

/// <summary>テストコレクション定義。PlaywrightWebAppFixture を1回だけ生成し共有。</summary>
[CollectionDefinition("Playwright")]
public class PlaywrightCollection : ICollectionFixture<PlaywrightWebAppFixture>;
