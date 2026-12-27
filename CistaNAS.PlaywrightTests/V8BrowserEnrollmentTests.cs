using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

[Collection("Playwright")]
public sealed class V8BrowserEnrollmentTests(PlaywrightWebAppFixture fixture)
{
    [Fact]
    public async Task OrdinaryLoginEnrollsOnceAndReadsBackSamePublicIdentity()
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        int puts = 0;
        page.Request += (_, request) =>
        {
            if (request.Method == "PUT" && new Uri(request.Url).AbsolutePath == "/api/v8/signing-identity")
                Interlocked.Increment(ref puts);
        };
        await page.GotoAsync(fixture.BaseUrl + "/login");
        await page.Locator("form input").Nth(0).FillAsync(PlaywrightWebAppFixture.Username);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(PlaywrightWebAppFixture.Password);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/volumes");
        await page.GetByRole(AriaRole.Link, new() { Name = "V8 署名 ID", Exact = true }).ClickAsync();
        await page.Locator("#v8-enroll-connect").ClickAsync();
        await page.Locator("#v8-enroll-password").WaitForAsync(new() { Timeout = 60000 });
        async Task Fill(string selector, string value)
        {
            await page.Locator(selector).FillAsync(value);
            await page.Locator(selector).PressAsync("Tab");
        }
        const string pass = "synthetic browser enrollment fixture";
        await Fill("#v8-enroll-password", pass);
        await Fill("#v8-enroll-repeat", pass + "-different");
        await page.Locator("#v8-enroll-prepare").ClickAsync();
        await page.Locator("#v8-enroll-status").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, Volatile.Read(ref puts));
        await Fill("#v8-enroll-password", pass);
        await Fill("#v8-enroll-repeat", pass);
        await page.Locator("#v8-enroll-prepare").ClickAsync();
        await page.Locator("#v8-enroll-prepared").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, Volatile.Read(ref puts));
        await page.Locator("#v8-enroll-confirm").ClickAsync();
        await page.Locator("#v8-enroll-fingerprint").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(1, Volatile.Read(ref puts));
        var card = JsonSerializer.Deserialize<V8ContactIdentityCard>(await page.Locator("#v8-enroll-card").InputValueAsync(),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v8/signing-identity");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", fixture.Token);
        using var response = await fixture.Http.SendAsync(request);
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        var enrollment = body.RootElement.GetProperty("enrollment").Deserialize<V8IdentityEnrollment>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        Assert.Equal(PlaywrightWebAppFixture.V8Deployment, card.DeploymentId);
        Assert.True(V8IdentityEnrollmentProof.Verify(enrollment, card.DeploymentId, card.UserId));
        Assert.Equal(card.SigningPublicKey, enrollment.Card.SigningPublicKey);
        Assert.Equal(card.Fingerprint, enrollment.Card.Fingerprint);
        Assert.Equal(card.SigningPublicKey, V8CommunicationIdentity.DerivePublicKey(System.Text.Encoding.UTF8.GetBytes(pass),
            enrollment.Salt, enrollment.DerivationVersion, card.DeploymentId, card.UserId));
        await page.Locator("#v8-enroll-connect").ClickAsync();
        await page.Locator("#v8-enroll-fingerprint").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(card.Fingerprint, await page.Locator("#v8-enroll-fingerprint").TextContentAsync());
        Assert.Equal(0, await page.Locator("#v8-enroll-password").CountAsync());
        Assert.Equal(1, Volatile.Read(ref puts));
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        Assert.Equal(0, await page.Locator("#v8-enroll-card").CountAsync());
        Console.WriteLine("V8_BROWSER_ORDINARY_ENROLLMENT_NATIVE_PARITY_ONCE_READBACK");
    }
}
