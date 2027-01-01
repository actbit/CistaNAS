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
        int puts = 0, slotPosts = 0;
        page.Request += (_, request) =>
        {
            if (request.Method == "PUT" && new Uri(request.Url).AbsolutePath == "/api/v8/signing-identity")
                Interlocked.Increment(ref puts);
            if (request.Method == "POST" && new Uri(request.Url).AbsolutePath == "/api/v8/receiver-slots")
                Interlocked.Increment(ref slotPosts);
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
        await page.GetByRole(AriaRole.Link, new() { Name = "V8 受信スロット", Exact = true }).ClickAsync();
        await page.Locator("#v8-slots-deployment").WaitForAsync();
        await Fill("#v8-slots-deployment", card.DeploymentId.ToString("D"));
        await Fill("#v8-slots-self-id", card.UserId);
        await Fill("#v8-slots-self-pin", card.Fingerprint);
        await page.Locator("#v8-slots-connect").ClickAsync();
        await page.Locator("#v8-slots-confirmed").WaitForAsync(new() { Timeout = 60000 });
        var contact = V8ContactIdentity.CreateCard(card.DeploymentId, "synthetic-slot-owner",
            V8CommunicationIdentity.DerivePublicKey("synthetic native owner"u8, new byte[32], 1, card.DeploymentId, "synthetic-slot-owner"));
        await Fill("#v8-slots-owner-card", JsonSerializer.Serialize(contact, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
        await Fill("#v8-slots-owner-id", contact.UserId);
        await Fill("#v8-slots-owner-pin", new string('0', 64));
        await page.Locator("#v8-slots-add-owner").ClickAsync();
        await page.Locator("#v8-slots-status").WaitForAsync();
        Assert.Equal(0, await page.Locator("#v8-slots-owners li").CountAsync());
        await Fill("#v8-slots-owner-pin", contact.Fingerprint);
        await page.Locator("#v8-slots-add-owner").ClickAsync();
        await page.Locator("#v8-slots-owners li").WaitForAsync();
        await Fill("#v8-slots-max", "7");
        await Fill("#v8-slots-pass", pass);
        await Fill("#v8-slots-repeat", pass);
        await Fill("#v8-slots-comm", pass);
        await page.Locator("#v8-slots-prepare").ClickAsync();
        await page.Locator("#v8-slots-status").WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(0, Volatile.Read(ref slotPosts));
        const string slotPassword = "synthetic separate slot fixture";
        await Fill("#v8-slots-pass", slotPassword);
        await Fill("#v8-slots-repeat", slotPassword);
        await Fill("#v8-slots-comm", pass);
        await page.Locator("#v8-slots-prepare").ClickAsync();
        await page.Locator("#v8-slots-prepared").WaitForAsync(new() { Timeout = 120000 });
        Assert.Equal(0, Volatile.Read(ref slotPosts));
        var pending = await page.Locator("#v8-slots-prepared").TextContentAsync() ?? "";
        Guid slotId = Guid.Parse(pending.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]);
        await page.Locator("#v8-slots-submit").ClickAsync();
        await page.Locator("#v8-slots-list").GetByText($"{slotId:D} · 0 / 7", new() { Exact = true }).WaitForAsync(new() { Timeout = 60000 });
        Assert.Equal(1, Volatile.Read(ref slotPosts));
        Assert.Equal(0, await page.Locator("[data-edit-slot]").CountAsync()); // Old/ordinary optional control route does not advertise edits.
        using var slotRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v8/receiver-slots/" + slotId.ToString("D"));
        slotRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", fixture.Token);
        using var slotResponse = await fixture.Http.SendAsync(slotRequest);
        slotResponse.EnsureSuccessStatusCode();
        var slot = JsonSerializer.Deserialize<V8ReceiverSlotRegistration>(await slotResponse.Content.ReadAsByteArrayAsync(),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var self = new V8SlotSignerPin(card.UserId, card.Fingerprint);
        Assert.True(V8SlotSignatures.VerifyPolicy(slot.Policy, slot.PolicySignature, self, card.SigningPublicKey, card.DeploymentId, slotId, 1));
        var allowed = Assert.Single(slot.UserSet);
        Assert.Equal(contact.UserId, allowed.UserId);
        Assert.Equal(contact.Fingerprint, allowed.Fingerprint);
        Assert.True(V8SlotSignatures.VerifyUserSetEntry(slot.Policy, allowed, self, card.SigningPublicKey));
        Assert.Equal(7, slot.Policy.MaxVolumes);
        Assert.Equal(V8SlotIdentity.DerivePublicKey(slotPassword, slot.Policy.DerivationSalt, slot.Policy.DerivationVersion, slotId, card.UserId), slot.SlotEncryptionPublicKey);
        Console.WriteLine("V8_BROWSER_ORDINARY_SLOT_NATIVE_PARITY_WRONG_PIN_EQUAL_PASSWORD_REFUSED");
        await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
        await page.Locator("#v8-slots-confirmed").WaitForAsync(new() { State = WaitForSelectorState.Detached });
        Assert.Equal(0, await page.Locator("#v8-slots-list").CountAsync());
        Console.WriteLine("V8_BROWSER_ORDINARY_ENROLLMENT_NATIVE_PARITY_ONCE_READBACK");
    }
}
