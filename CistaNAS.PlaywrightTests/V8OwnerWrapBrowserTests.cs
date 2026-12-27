using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.PlaywrightTests;

/// <summary>Actual Chromium WebCrypto/hash-wasm interop with the native V8
/// owner wrap. This is the browser crypto prerequisite, not an owner UI or
/// live V8 volume serving claim.</summary>
[Collection("Playwright")]
public sealed class V8OwnerWrapBrowserTests(PlaywrightWebAppFixture fixture)
{
    [Fact]
    public async Task NativeV8OwnerWrapOpensInBrowserOnlyForExactBindingAndPassword()
    {
        var scope = new V8OwnerBootstrapScope(Guid.NewGuid(), Guid.NewGuid(), "Fixture-Owned/大文字", 8, 1);
        const string password = "fixture-v8-browser-日本語";
        byte[] utf8 = Encoding.UTF8.GetBytes(password);
        using var bootstrap = V8OwnerPasswordBootstrap.Create(scope, utf8);
        string expected = Convert.ToHexString(SHA256.HashData(bootstrap.GroupKey.Borrow()));
        CryptographicOperations.ZeroMemory(utf8);
        var wrap = bootstrap.PasswordWrap;
        string binding = $"CistaNAS/v8/owner-password/v1/{scope.DeploymentId:N}/{scope.VolumeId:N}/epoch-1/{scope.OwnerId}";
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync(fixture.BaseUrl);
        await page.WaitForFunctionAsync("() => !!globalThis.hashwasm?.argon2id && !!crypto.subtle");
        var result = await page.EvaluateAsync<JsonElement>(@"async (a) => {
            const m = await import('./js/e2ee.js');
            const encode = s => new TextEncoder().encode(s);
            const hex = a => Array.from(new Uint8Array(a), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
            const pass = encode(a.password);
            const key = await m.openV8OwnerGroupKey(a.binding, a.salt, a.nonce, a.ciphertext, a.tag, pass);
            let digest;
            try { digest = hex(await crypto.subtle.digest('SHA-256', key)); }
            finally { key.fill(0); }
            async function rejects(binding, password, tag) {
                const bytes = encode(password);
                try {
                    const unexpected = await m.openV8OwnerGroupKey(binding, a.salt, a.nonce, a.ciphertext, tag, bytes);
                    unexpected.fill(0);
                    return false;
                } catch { return bytes.every(x => x === 0); }
            }
            return {
                digest, inputCleared: pass.every(x => x === 0),
                wrongOwner: await rejects(a.binding + '-other', a.password, a.tag),
                wrongPassword: await rejects(a.binding, a.password + '-other', a.tag),
                wrongTag: await rejects(a.binding, a.password, a.badTag)
            };
        }", new
        {
            binding, password,
            salt = Convert.ToBase64String(wrap.Kdf.Salt),
            nonce = Convert.ToBase64String(wrap.WrappedMasterKey.Nonce),
            ciphertext = Convert.ToBase64String(wrap.WrappedMasterKey.Ciphertext),
            tag = Convert.ToBase64String(wrap.WrappedMasterKey.Tag),
            badTag = Convert.ToBase64String(wrap.WrappedMasterKey.Tag.Select((b, i) => i == 0 ? (byte)(b ^ 1) : b).ToArray())
        });
        Assert.Equal(expected, result.GetProperty("digest").GetString());
        Assert.True(result.GetProperty("inputCleared").GetBoolean());
        Assert.True(result.GetProperty("wrongOwner").GetBoolean());
        Assert.True(result.GetProperty("wrongPassword").GetBoolean());
        Assert.True(result.GetProperty("wrongTag").GetBoolean());
        Console.WriteLine("V8_BROWSER_NATIVE_OWNER_WRAP WEBCRYPTO_ARGON2 FULL_KEY_SHA WRONG_BINDING_PASSWORD_TAG_REFUSED");
    }
}
