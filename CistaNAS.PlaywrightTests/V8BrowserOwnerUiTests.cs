using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

/// <summary>Real Chromium WASM UI + ordinary stock login and a generated
/// signed V8 HTTP response fixture. The separate stock writer integration
/// verifies asset routing; this fixture does not claim live storage I/O.</summary>
[Collection("Playwright")]
public sealed class V8BrowserOwnerUiTests(PlaywrightWebAppFixture fixture)
{
    [Fact]
    public async Task NormalBrowserLoginRequiresIndependentPinAndVerifiedNamespaceAndClearsOnLogout()
    {
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), node = Guid.NewGuid();
        const string owner = "fixture-browser-owner", pass = "独立 V8 fixture パスワード", directory = "ブラウザ確認済み";
        byte[] phrase = "fixture signing phrase"u8.ToArray(), passwordBytes = Encoding.UTF8.GetBytes(pass);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
        using var bootstrap = V8OwnerPasswordBootstrap.Create(scope, passwordBytes);
        byte[] group = bootstrap.GroupKey.Borrow().ToArray();
        V8AuthenticatedNamespaceRecord signed;
        try
        {
            var mutation = new V8NamespaceMutation(deployment, volume, node, null, null, 1, 1, 0, node);
            signed = V8NamespaceRecords.Seal(directory, group, mutation, pin, phrase, enrollment.Salt, 1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(group);
        }
        var valid = new V8NamespaceSnapshot(deployment, volume, 1, 1, [new(signed, null, null)]);
        var damagedSignature = signed.Signature.ToArray();
        damagedSignature[0] ^= 1;
        var invalid = valid with { Entries = [new(signed with { Signature = damagedSignature }, null, null)] };
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        bool redirect = true, tamper = false;
        int redirected = 0, namespaceRequests = 0, ownerListRequests = 0;
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await page.RouteAsync("**/v8-redirect-probe", async route =>
        {
            Interlocked.Increment(ref redirected);
            await route.FulfillAsync(new() { Status = 200, Body = "unexpected redirect" });
        });
        await page.RouteAsync("**/api/v8/**", async route =>
        {
            var path = new Uri(route.Request.Url).AbsolutePath;
            var headers = new Dictionary<string,string>
            {
                ["cache-control"] = "no-store",
                ["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-read-only-v1",
            };
            Task Json(object body) => route.FulfillAsync(new()
            {
                Status = 200, ContentType = "application/json", Headers = headers,
                Body = JsonSerializer.Serialize(body, json),
            });
            if (path == "/api/v8/browser-profile" && route.Request.Method == "GET")
            {
                headers["X-CistaNAS-V8-Browser-Profile"] = "prepared-normal-v1";
                await route.FulfillAsync(new() { Status = 204, Headers = headers });
            }
            else if (path == "/api/v8/signing-identity" && route.Request.Method == "GET")
            {
                if (Volatile.Read(ref redirect))
                {
                    await route.FulfillAsync(new() { Status = 302, Headers = new Dictionary<string,string> { ["location"] = "/v8-redirect-probe" } });
                    return;
                }
                await Json(new { deploymentId = deployment, userId = owner, enrollment });
            }
            else if (path == "/api/v8/owner/volumes/capability" && route.Request.Method == "HEAD")
            {
                headers["X-CistaNAS-V8-Owner-Capability"] = "owner-volumes-v1";
                await route.FulfillAsync(new() { Status = 204, Headers = headers });
            }
            else if (path == "/api/v8/owner/volumes" && route.Request.Method == "GET")
            {
                Interlocked.Increment(ref ownerListRequests);
                await Json(new { deploymentId = deployment, ownerId = owner, volumeIds = new[] { volume }, nextAfter = (Guid?)null });
            }
            else if (path == $"/api/v8/owner/volumes/{volume:D}" && route.Request.Method == "GET")
                await Json(new { scope, passwordWrap = bootstrap.PasswordWrap });
            else if (path == $"/api/v8/owner/volumes/{volume:D}/namespace" && route.Request.Method == "GET")
            {
                Interlocked.Increment(ref namespaceRequests);
                await Json(Volatile.Read(ref tamper) ? invalid : valid);
            }
            else
                await route.FulfillAsync(new() { Status = 404 });
        });

        await page.GotoAsync(fixture.BaseUrl + "/login");
        await page.Locator("form input").Nth(0).FillAsync(PlaywrightWebAppFixture.Username);
        await page.Locator("form input").Nth(0).PressAsync("Tab");
        await page.Locator("form input[type=password]").FillAsync(PlaywrightWebAppFixture.Password);
        await page.Locator("form input[type=password]").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
        await page.WaitForURLAsync("**/v8-owner");

        async Task Fill(string id, string value)
        {
            await page.Locator(id).FillAsync(value);
            await page.Locator(id).PressAsync("Tab");
        }
        await Fill("#v8-deployment", deployment.ToString("D"));
        await Fill("#v8-owner-id", owner);
        await Fill("#v8-owner-fingerprint", pin.Fingerprint);
        await page.Locator("#v8-owner-connect").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync();
        Assert.Equal(0, redirected);
        Assert.Equal(0, ownerListRequests);

        Volatile.Write(ref redirect, false);
        await Fill("#v8-owner-fingerprint", new string('0', 64));
        await page.Locator("#v8-owner-connect").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync();
        Assert.Equal(0, ownerListRequests);

        await Fill("#v8-owner-fingerprint", pin.Fingerprint);
        await page.Locator("#v8-owner-connect").ClickAsync();
        await page.Locator("#v8-owner-confirmed").WaitForAsync(new() { Timeout = 60000 });
        await page.GetByRole(AriaRole.Button, new() { Name = volume.ToString("D"), Exact = true }).ClickAsync();

        await Fill("#v8-volume-password", pass + "-wrong");
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, namespaceRequests);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await page.Locator("#v8-owner-namespace").GetByText("フォルダ: " + directory, new() { Exact = true }).WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(1, namespaceRequests);

        Volatile.Write(ref tamper, true);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, await page.Locator("#v8-owner-namespace").CountAsync());
        Volatile.Write(ref tamper, false);
        await Fill("#v8-volume-password", pass);
        await page.Locator("#v8-owner-unlock").ClickAsync();
        await page.Locator("#v8-owner-namespace").GetByText("フォルダ: " + directory, new() { Exact = true }).WaitForAsync(new() { Timeout = 60000 });
        Assert.True(await page.EvaluateAsync<bool>("(secret) => !JSON.stringify(sessionStorage).includes(secret) && !JSON.stringify(localStorage).includes(secret)", pass));
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        await page.Locator("#v8-owner-namespace").WaitForAsync(new() { State = WaitForSelectorState.Detached });
        Assert.Equal(0, await page.Locator("#v8-owner-confirmed").CountAsync());
        Assert.Equal(0, await page.Locator("#v8-volume-password").CountAsync());
        Console.WriteLine("V8_BROWSER_OWNER_UI ACTUAL_LOGIN SIGNED_NAME WRONG_PIN_PASSWORD_SIGNATURE_REDIRECT_REFUSED LOGOUT_CLEARED SYNTHETIC_V8_HTTP");
    }
}
