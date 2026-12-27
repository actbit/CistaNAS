using System.Security.Cryptography;
using System.Text;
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
            resolvedStreams: true, normalHttpsWriterProgram: true, normalBrowser: UseNormalBrowserAsync);

    private static async Task UseNormalBrowserAsync(NormalBrowserCase fixture)
    {
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        // This fresh test-only context trusts the generated, isolated loopback
        // fixture certificate, exactly as the existing Playwright fixture does.
        await using var context = await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true });
        var page = await context.NewPageAsync();
        int chunks = 0;
        page.Request += (_, request) =>
        {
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
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        await page.Locator("#v8-owner-preview-text").WaitForAsync(new() { State = WaitForSelectorState.Detached });
        Assert.Equal(0, await page.Locator("#v8-owner-namespace").CountAsync());
        fixture.Stop.ThrowIfCancellationRequested();
    }
}
