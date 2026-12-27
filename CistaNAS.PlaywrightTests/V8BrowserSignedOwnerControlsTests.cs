using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

/// <summary>Real Chromium/WASM owner controls against a generated signed wire fixture.
/// The separate stock PostgreSQL test qualifies server storage and active claims.</summary>
[Collection("Playwright")]
public sealed class V8BrowserSignedOwnerControlsTests(PlaywrightWebAppFixture fixture)
{
    private sealed record BrowserSignedAttachment(V8SlotAttachment Attachment, byte[] Signature);
    [Fact]
    public async Task BrowserCreatesSignedWrapAndSharesOnlyAfterExplicitConfirmation()
    {
        Guid deployment = Guid.NewGuid(), slotId = Guid.NewGuid();
        const string owner = "browser-signed-owner", recipient = "browser-signed-recipient";
        const string password = "fixture owner password 日本語", communication = "fixture communication password";
        byte[] ownerPhrase = Encoding.UTF8.GetBytes(communication), recipientPhrase = "fixture-recipient-signing"u8.ToArray(),
            slotPassword = "fixture-recipient-slot-password"u8.ToArray(), passwordBytes = Encoding.UTF8.GetBytes(password);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(ownerPhrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var receiver = V8CommunicationIdentity.CreateEnrollment(recipientPhrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, recipient);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var recipientPin = new V8SlotSignerPin(recipient, receiver.Card.Fingerprint);
        byte[] salt = RandomNumberGenerator.GetBytes(V8SlotIdentity.SaltSize);
        byte[] slotPublic = V8SlotIdentity.DerivePublicKey(slotPassword, salt, 1, slotId, recipient);
        var policy = new V8SlotPolicy(deployment, slotId, recipient, SHA256.HashData(slotPublic), salt, 1, 1, 1, [pin]);
        var policyProof = V8CommunicationIdentity.SignPolicy(recipientPhrase, receiver.Salt, 1, deployment, recipientPin, policy);
        var registration = new V8ReceiverSlotRegistration(policy, policyProof.Signature, slotPublic, policyProof.UserSet);
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        V8SignedOwnerVolumeBootstrap? stored = null;
        BrowserSignedAttachment? attached = null;
        string? exactCreation = null, exactShare = null;
        int createWrites = 0, shareWrites = 0;
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await page.RouteAsync("**/api/v8/**", async route =>
        {
            string path = new Uri(route.Request.Url).AbsolutePath;
            string method = route.Request.Method;
            var headers = new Dictionary<string,string>
            {
                ["cache-control"] = "no-store",
                ["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-signed-volume-control-v1",
            };
            Task Json(object body) => route.FulfillAsync(new()
            {
                Status = 200, ContentType = "application/json", Headers = headers,
                Body = JsonSerializer.Serialize(body, json)
            });
            if (path == "/api/v8/browser-profile" && method == "GET")
            {
                headers["X-CistaNAS-V8-Browser-Profile"] = "prepared-normal-v1";
                await route.FulfillAsync(new() { Status = 204, Headers = headers });
            }
            else if (path == "/api/v8/signing-identity" && method == "GET")
                await Json(new { deploymentId = deployment, userId = owner, enrollment });
            else if (path == "/api/v8/owner/volumes/capability" && method == "HEAD")
            {
                headers["X-CistaNAS-V8-Owner-Capability"] = "owner-volumes-v1";
                await route.FulfillAsync(new() { Status = 204, Headers = headers });
            }
            else if (path == "/api/v8/owner/volumes" && method == "GET")
                await Json(new { deploymentId = deployment, ownerId = owner, volumeIds = Array.Empty<Guid>(), nextAfter = (Guid?)null });
            else if (path == $"/api/v8/share-targets/{slotId:D}" && method == "GET")
                await Json(new { slot = registration, recipientSigningPublicKey = receiver.Card.SigningPublicKey });
            else if (path.StartsWith("/api/v8/owner/volumes/", StringComparison.Ordinal))
            {
                var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
                Guid volume = Guid.Parse(parts[4]);
                if (parts.Length == 6 && parts[5] == "signed-creation" && method == "PUT")
                {
                    string body = route.Request.PostData ?? throw new InvalidDataException();
                    Assert.DoesNotContain(password, body);
                    Assert.DoesNotContain(communication, body);
                    var draft = Assert.IsType<V8SignedOwnerVolumeBootstrap>(JsonSerializer.Deserialize<V8SignedOwnerVolumeBootstrap>(body, json));
                    Assert.True(V8OwnerVolumeCreationVerification.Verify(draft, new(deployment, volume, owner, 8, 1), pin, enrollment.Card));
                    createWrites++;
                    if (createWrites == 1)
                    {
                        exactCreation = body;
                        stored = draft;
                        await route.AbortAsync();
                    }
                    else
                    {
                        Assert.Equal(exactCreation, body);
                        await route.FulfillAsync(new() { Status = 204, Headers = headers });
                    }
                }
                else if (stored is { } confirmed && confirmed.Proof.Scope.VolumeId == volume)
                {
                    if (parts.Length == 6 && parts[5] == "signed-creation" && method == "GET") await Json(confirmed);
                    else if (parts.Length == 5 && method == "GET")
                        await Json(new { scope = confirmed.Proof.Scope, passwordWrap = confirmed.PasswordWrap });
                    else if (parts.Length == 7 && parts[5] == "recipients" && parts[6] == slotId.ToString("D") && method == "PUT")
                    {
                        string body = route.Request.PostData ?? throw new InvalidDataException();
                        Assert.DoesNotContain(password, body);
                        Assert.DoesNotContain(communication, body);
                        var draft = Assert.IsType<BrowserSignedAttachment>(JsonSerializer.Deserialize<BrowserSignedAttachment>(body, json));
                        shareWrites++;
                        if (shareWrites == 1)
                        {
                            attached = draft;
                            exactShare = body;
                            await route.AbortAsync();
                        }
                        else
                        {
                            Assert.Equal(exactShare, body);
                            await route.FulfillAsync(new() { Status = 204, Headers = headers });
                        }
                    }
                    else await route.FulfillAsync(new() { Status = 404 });
                }
                else await route.FulfillAsync(new() { Status = 404 });
            }
            else await route.FulfillAsync(new() { Status = 404 });
        });
        try
        {
            await page.GotoAsync(fixture.BaseUrl + "/login");
            await page.Locator("form input").Nth(0).FillAsync(PlaywrightWebAppFixture.Username);
            await page.Locator("form input").Nth(0).PressAsync("Tab");
            await page.Locator("form input[type=password]").FillAsync(PlaywrightWebAppFixture.Password);
            await page.Locator("form input[type=password]").PressAsync("Tab");
            await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
            await page.WaitForURLAsync("**/v8-owner");
            async Task Fill(string selector, string value)
            {
                await page.Locator(selector).FillAsync(value);
                await page.Locator(selector).PressAsync("Tab");
            }
            await Fill("#v8-deployment", deployment.ToString("D")); await Fill("#v8-owner-id", owner);
            await Fill("#v8-owner-fingerprint", pin.Fingerprint);
            await page.Locator("#v8-owner-connect").ClickAsync();
            await page.Locator("#v8-owner-confirmed").WaitForAsync(new() { Timeout = 60000 });
            await Fill("#v8-create-password", password);
            await Fill("#v8-create-repeat", password);
            await Fill("#v8-create-communication", communication);
            await page.Locator("#v8-create-prepare").ClickAsync();
            await page.Locator("#v8-create-prepared").WaitForAsync(new() { Timeout = 60000 });
            Assert.Equal(0, createWrites);
            Assert.Equal(0, await page.Locator("#v8-create-password").CountAsync());
            await page.Locator("#v8-create-confirm").ClickAsync();
            await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
            Assert.Equal(1, createWrites);
            await page.Locator("#v8-create-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-create-status")).ToContainTextAsync("読み戻しを確認", new() { Timeout = 60000 });
            Assert.Equal(2, createWrites);
            var created = Assert.IsType<V8SignedOwnerVolumeBootstrap>(stored);
            await Fill("#v8-share-slot", slotId.ToString("D")); await Fill("#v8-share-recipient", recipient);
            await Fill("#v8-share-fingerprint", recipientPin.Fingerprint);
            await page.Locator("#v8-share-verify").ClickAsync();
            await page.Locator("#v8-share-target-confirmed").WaitForAsync(new() { Timeout = 60000 });
            await Fill("#v8-share-password", password);
            await Fill("#v8-share-communication", communication);
            await page.Locator("#v8-share-prepare").ClickAsync();
            await page.Locator("#v8-share-prepared").WaitForAsync(new() { Timeout = 60000 });
            Assert.Equal(0, shareWrites);
            await page.Locator("#v8-share-confirm").ClickAsync();
            await page.Locator("#v8-owner-error").WaitForAsync(new() { Timeout = 60000 });
            Assert.Equal(1, shareWrites);
            await page.Locator("#v8-share-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-share-status")).ToContainTextAsync("共有を送信", new() { Timeout = 60000 });
            Assert.Equal(2, shareWrites);
            using var nativeOpened = V8OwnerPasswordBootstrap.Open(created.Proof.Scope, created.PasswordWrap, passwordBytes);
            var signedAttachment = Assert.IsType<BrowserSignedAttachment>(attached);
            var shareScope = new V8SlotGroupKeyScope(deployment, slotId, created.Proof.Scope.VolumeId, owner, 1, 1,
                V8SlotSignatures.GetPolicyDigest(policy));
            byte[] recipientGroup = V8SlotGroupKeyEnvelope.OpenForRecipient(slotPassword, shareScope, policy, registration.PolicySignature,
                recipientPin, receiver.Card.SigningPublicKey, slotPublic, signedAttachment.Attachment, signedAttachment.Signature, enrollment.Card.SigningPublicKey);
            try { Assert.True(nativeOpened.Borrow().SequenceEqual(recipientGroup)); }
            finally { CryptographicOperations.ZeroMemory(recipientGroup); }
            Console.WriteLine("V8_BROWSER_SIGNED_CREATE_SHARE CHROMIUM EXACT_REPLAY LOCAL_WRAP NATIVE_RECIPIENT_KEY_EQUAL");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerPhrase); CryptographicOperations.ZeroMemory(recipientPhrase);
            CryptographicOperations.ZeroMemory(slotPassword); CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
