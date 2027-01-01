#if CISTANAS_PG_BROWSER_QA
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Playwright;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class StandardFirstSetupBrowserFactAttribute : FactAttribute
{
    public StandardFirstSetupBrowserFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_BROWSER_FIRST_SETUP_ROOT")) ||
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")))
            Skip = "Requires the dedicated synthetic browser root and actual packaged Program.";
    }
}

public sealed class V8StandardLocalFirstSetupBrowserTests
{
    [StandardFirstSetupBrowserFact]
    public Task ActualWasmFirstSetupThroughRestartAndNormalBrowserWriteRestoresIndependentPair()
        => VerifyPackagedAsync(Environment.GetEnvironmentVariable("CISTANAS_QA_BROWSER_FIRST_SETUP_ROOT")!,
            Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!);

    // Also used by the ordinary Chromium regression project. Its caller owns
    // the fresh packaging/fixture directories; no process-global env changes.
    public static async Task VerifyPackagedAsync(string parent, string program)
    {
        Assert.True(Path.IsPathFullyQualified(parent) && Directory.Exists(parent));
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program) && Path.GetFileName(program) == "CistaNAS.Web.dll");
        Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(program)!, "wwwroot", "index.html")), "Use the actual packaged WASM assets, never a mocked page");
        string root = Path.Combine(parent, "native-v8-setup-browser-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string data = Path.Combine(root, "legacy"), backup = Path.Combine(root, "pairs");
        const string user = "qa-browser-first-setup", pass = "Synthetic-Browser-Setup-91!", signing = "synthetic browser setup signing phrase",
            volumePassword = "synthetic native independent volume phrase", fileName = "native-setup-fixture.bin", directoryName = "native-setup-folder";
        string body = Path.Combine(root, fileName);
        byte[] oracle = Enumerable.Range(0, 1048589).Select(i => (byte)(i * 29 + 11)).ToArray();
        await File.WriteAllBytesAsync(body, oracle);
        string expectedSha = Convert.ToHexString(SHA256.HashData(oracle)); CryptographicOperations.ZeroMemory(oracle);
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        var ct = stop.Token;
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback); req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddHours(1));
        string certPath = Path.Combine(root, "synthetic-server.pfx"), certPassword = Guid.NewGuid().ToString("N");
        File.WriteAllBytes(certPath, cert.Export(X509ContentType.Pfx, certPassword));
        byte[] certHash = SHA256.HashData(cert.RawData);
        string spki = Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
        int port;
        using (var portProbe = new TcpListener(IPAddress.Loopback, 0))
        { portProbe.Start(); port = ((IPEndPoint)portProbe.LocalEndpoint).Port; portProbe.Stop(); }
        var origin = new Uri($"https://127.0.0.1:{port}/");
        HttpClientHandler Trust() => new()
        {
            AllowAutoRedirect = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (request, presented, _, errors) =>
                request.RequestUri is { } uri && uri.Scheme == origin.Scheme && uri.Host == origin.Host && uri.Port == origin.Port
                && presented is not null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
                && CryptographicOperations.FixedTimeEquals(SHA256.HashData(presented.RawData), certHash)
        };
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new() { Headless = true,
            Args = [$"--ignore-certificate-errors-spki-list={spki}"] });
        await using var context = await browser.NewContextAsync();
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(90000);
        int firstWrites = 0, legacyWrites = 0;
        page.Request += (_, request) =>
        {
            if (new Uri(request.Url) is not { } uri || uri.Host != origin.Host || uri.Port != origin.Port) return;
            if (request.Method == "PUT" && uri.AbsolutePath.EndsWith("/first-signed-creation", StringComparison.Ordinal))
                Interlocked.Increment(ref firstWrites);
            if (request.Method is "POST" or "PUT" or "DELETE" or "PATCH" &&
                (uri.AbsolutePath.StartsWith("/api/v1/volumes", StringComparison.Ordinal) ||
                 uri.AbsolutePath.StartsWith("/api/v7/groups", StringComparison.Ordinal) ||
                 uri.AbsolutePath.StartsWith("/api/v1/e2ee", StringComparison.Ordinal)))
                Interlocked.Increment(ref legacyWrites);
        };
        async Task Fill(string selector, string value)
        { ct.ThrowIfCancellationRequested(); await page.Locator(selector).FillAsync(value); await page.Locator(selector).PressAsync("Tab"); }
        async Task Screenshot(string file) => await page.ScreenshotAsync(new() { Path = Path.Combine(root, file + ".png"), FullPage = true });
        Fixture? child = null;
        try
        {
            child = await Start("stage1", null);
            Assert.Equal(200, (await page.GotoAsync(new Uri(origin, "setup").AbsoluteUri))!.Status);
            await page.Locator("form input").Nth(0).WaitForAsync();
            Assert.Equal(0, await page.Locator("#chkVol").CountAsync());
            await Screenshot("01-account-only");
            await page.Locator("form input").Nth(0).FillAsync(user);
            await page.Locator("form input[type=password]").Nth(0).FillAsync(pass);
            await page.Locator("form input[type=password]").Nth(1).FillAsync(pass);
            await page.GetByRole(AriaRole.Button, new() { Name = "セットアップ完了" }).ClickAsync();
            await page.WaitForURLAsync("**/v8-first-setup");
            await page.Locator("#v8-first-connect").ClickAsync();
            await Fill("#v8-first-password", signing); await Fill("#v8-first-password-repeat", signing);
            await page.Locator("#v8-first-prepare").ClickAsync();
            await page.Locator("#v8-first-fingerprint").WaitForAsync();
            string pin = (await page.Locator("#v8-first-fingerprint").TextContentAsync())!.Trim();
            Assert.Equal(64, pin.Length); Assert.Equal(0, firstWrites); Assert.Equal(0, legacyWrites);
            string setupConfig = (await page.Locator("#v8-first-setup-config").TextContentAsync())!;
            var setup = Parse(setupConfig, first: true);
            string deployment = setup["CistaNas__V8__DeploymentId"], stableOwner = setup["CistaNas__V8__StandardLocal__FirstSetup__OwnerId"];
            Assert.Equal(pin, setup["CistaNas__V8__StandardLocal__FirstSetup__OwnerFingerprint"]);
            await Screenshot("02-public-draft");
            await Fill("#v8-first-pin", pin == new string('A',64) ? new string('B',64) : new string('A',64));
            await page.Locator("#v8-first-create").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-first-status")).ToContainTextAsync("確認してください");
            Assert.Equal(0, firstWrites);
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            // Keep the actual tab and its RAM-only public draft through the restart.
            child = await Start("stage2", setup);
            await Fill("#v8-first-pin", pin);
            await Fill("#v8-first-signature-password", signing);
            await Fill("#v8-first-volume-password", signing); await Fill("#v8-first-volume-repeat", signing);
            await page.Locator("#v8-first-create").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-first-status")).ToContainTextAsync("確認してください");
            await Assertions.Expect(page.Locator("#v8-first-signature-password")).ToHaveValueAsync("");
            await Assertions.Expect(page.Locator("#v8-first-volume-password")).ToHaveValueAsync("");
            Assert.Equal(0, firstWrites);
            await Fill("#v8-first-signature-password", signing);
            await Fill("#v8-first-volume-password", volumePassword); await Fill("#v8-first-volume-repeat", volumePassword);
            await page.Locator("#v8-first-create").ClickAsync();
            await page.Locator("#v8-first-complete").WaitForAsync();
            Assert.Equal(1, firstWrites);
            string normalConfig = (await page.Locator("#v8-first-normal-config").TextContentAsync())!;
            var normal = Parse(normalConfig, first: false);
            string volumeId = normal["CistaNas__V8__StandardLocal__VolumePins__0__VolumeId"];
            Assert.Equal(stableOwner, normal["CistaNas__V8__StandardLocal__VolumePins__0__OwnerId"]);
            Assert.Equal(pin, normal["CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"]);
            Assert.Equal(deployment, normal["CistaNas__V8__DeploymentId"]);
            await Screenshot("03-exact-readback");
            Assert.True(await page.EvaluateAsync<bool>("secrets => { const persisted = JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]); return !localStorage.getItem('cista_jwt') && !sessionStorage.getItem('cista_jwt') && !sessionStorage.getItem('cista_jwt_expires') && secrets.every(v => !persisted.includes(v)); }",
                new[] { pass, signing, volumePassword, pin }));
            await page.CloseAsync();
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            Assert.Single(Directory.GetDirectories(backup));
            child = await Start("normal", normal);
            page = await context.NewPageAsync();
            page.SetDefaultTimeout(90000);
            Assert.Equal(200, (await page.GotoAsync(new Uri(origin, "login").AbsoluteUri))!.Status);
            await page.Locator("form input").Nth(0).FillAsync(user);
            await page.Locator("form input[type=password]").FillAsync(pass);
            await page.GetByRole(AriaRole.Button, new() { Name = "ログイン", Exact = true }).ClickAsync();
            await page.WaitForURLAsync("**/v8-owner");
            await Fill("#v8-deployment", deployment); await Fill("#v8-owner-id", stableOwner); await Fill("#v8-owner-fingerprint", pin);
            await page.Locator("#v8-owner-connect").ClickAsync();
            await page.Locator("#v8-owner-confirmed").WaitForAsync();
            await page.Locator("#v8-owner-volumes").GetByRole(AriaRole.Button, new() { Name = volumeId, Exact = true }).ClickAsync();
            await Fill("#v8-volume-password", volumePassword); await page.Locator("#v8-owner-unlock").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 0");
            await Fill("#v8-volume-password", volumePassword);
            await Fill("#v8-owner-destination", directoryName); await Fill("#v8-owner-communication-password", signing);
            await page.Locator("#v8-owner-mkdir").ClickAsync();
            await page.Locator("#v8-owner-operation-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-operation-status")).ToContainTextAsync("操作を確定しました");
            await Fill("#v8-volume-password", volumePassword); await page.Locator("#v8-owner-unlock").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 1");
            await page.Locator("#v8-owner-upload").SetInputFilesAsync(body);
            await Fill("#v8-volume-password", volumePassword);
            await Fill("#v8-owner-upload-signing-password", signing);
            await page.Locator("#v8-owner-upload-root").ClickAsync();
            await page.Locator("#v8-owner-upload-confirm").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-operation-status")).ToContainTextAsync("ファイルの保存を確定しました");
            await Fill("#v8-volume-password", volumePassword); await page.Locator("#v8-owner-unlock").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-owner-revision")).ToHaveTextAsync("確認済みリビジョン: 2");
            await page.GetByRole(AriaRole.Button, new() { Name = "ファイル: " + fileName, Exact = true }).WaitForAsync();
            await Screenshot("04-normal-file-and-folder");
            // Independent authenticated read-only verifier of the actual UI commit.
            using var http = new HttpClient(Trust()) { BaseAddress = origin };
            string token = await new CistaNasApiClient(http).LoginAsync(user, pass, ct);
            using var verifier = new CistaNasV8SigningIdentityClient(origin, token, Trust());
            var own = Assert.IsType<V8OwnSigningIdentity>(await verifier.GetOwnAsync(ct));
            var verifiedPin = new V8SlotSignerPin(stableOwner, pin);
            var login = verifier.BindOwnerVolumes(own, Guid.Parse(deployment), verifiedPin);
            var volume = Assert.IsType<V8OwnOwnerVolume>(await verifier.ReadOwnOwnerVolumeAsync(login, Guid.Parse(volumeId), ct));
            using var group = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, System.Text.Encoding.UTF8.GetBytes(volumePassword));
            byte[] key = group.Borrow().ToArray();
            string fileId;
            try
            {
                var names = Assert.IsType<V8VerifiedNamespace>(await verifier.ListVerifiedOwnerNamespaceAsync(login, own.Enrollment!.Card, Guid.Parse(volumeId), 1, key, ct));
                var entry = Assert.Single(names.Entries, n => n.RelativePath == fileName);
                var fileScope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(1, fileScope.ContentGeneration);
                fileId = fileScope.File.FileId.ToString("D");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            // Actual same-origin WASM slot creation/edit against the ordinary
            // StandardLocal writer; only the disposable fixture's own verified pin.
            using var slotWorkspace = new V8ReceiverSlotWorkspace(verifier, own, Guid.Parse(deployment), verifiedPin, ct);
            Assert.Empty((await slotWorkspace.ListAsync(ct: ct))!.Slots);
            Assert.True(slotWorkspace.CanEditUnusedSlots);
            await page.GetByRole(AriaRole.Link, new() { Name = "V8 受信スロット", Exact = true }).ClickAsync();
            await Fill("#v8-slots-deployment", deployment); await Fill("#v8-slots-self-id", stableOwner);
            await Fill("#v8-slots-self-pin", pin);
            await page.Locator("#v8-slots-connect").ClickAsync();
            await page.Locator("#v8-slots-confirmed").WaitForAsync();
            string ownCard = JsonSerializer.Serialize(own.Enrollment!.Card, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            async Task ConfirmOwner()
            {
                await Fill("#v8-slots-owner-card", ownCard);
                await Fill("#v8-slots-owner-id", stableOwner); await Fill("#v8-slots-owner-pin", pin);
                await page.Locator("#v8-slots-add-owner").ClickAsync();
                await page.Locator("#v8-slots-owners li").WaitForAsync();
            }
            await ConfirmOwner();
            await Fill("#v8-slots-max", "2");
            const string slotPassword = "synthetic independent slot password";
            await Fill("#v8-slots-pass", slotPassword); await Fill("#v8-slots-repeat", slotPassword);
            await Fill("#v8-slots-comm", signing);
            await page.Locator("#v8-slots-prepare").ClickAsync();
            await page.Locator("#v8-slots-prepared").WaitForAsync();
            Guid slotId = Guid.Parse((await page.Locator("#v8-slots-prepared").TextContentAsync())!.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]);
            await page.Locator("#v8-slots-submit").ClickAsync();
            var editButton = page.Locator($"[data-edit-slot='{slotId:D}']");
            await editButton.WaitForAsync();
            var original = Assert.IsType<V8ReceiverSlotRegistration>(await slotWorkspace.ReadAsync(slotId, ct));
            Assert.Equal(1, original.Policy.Generation);
            await editButton.ClickAsync();
            await page.Locator("#v8-slots-edit-reviewed").WaitForAsync();
            Assert.Equal(0, await page.Locator("#v8-slots-pass").CountAsync());
            await Screenshot("05-slot-reviewed");
            await ConfirmOwner();
            await Fill("#v8-slots-max", "4"); await Fill("#v8-slots-comm", signing);
            await page.Locator("#v8-slots-edit-submit").ClickAsync();
            await Assertions.Expect(page.Locator("#v8-slots-status")).ToContainTextAsync("署名済み内容を照合しました");
            var updated = Assert.IsType<V8ReceiverSlotRegistration>(await slotWorkspace.ReadAsync(slotId, ct));
            Assert.Equal(2, updated.Policy.Generation); Assert.Equal(4, updated.Policy.MaxVolumes);
            Assert.Equal(original.SlotEncryptionPublicKey, updated.SlotEncryptionPublicKey);
            Assert.Equal(original.Policy.DerivationSalt, updated.Policy.DerivationSalt);
            Assert.Equal(original.Policy.Owners.ToArray(), updated.Policy.Owners.ToArray());
            await Assertions.Expect(page.Locator("#v8-slots-comm")).ToHaveValueAsync("");
            await Screenshot("06-slot-updated");
            Console.WriteLine("V8_BROWSER_STANDARD_LOCAL_UNUSED_SLOT_EDIT_SIGNED_READBACK_SAME_KEM");
            // Seed an actual signed attachment to this synthetic account's own
            // test volume; the policy edit itself must be through the real WASM UI.
            var shareTarget = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                await verifier.ReadShareTargetAsync(login, slotId, verifiedPin, ct));
            byte[] ownerPassword = System.Text.Encoding.UTF8.GetBytes(volumePassword);
            byte[] communicationPassword = System.Text.Encoding.UTF8.GetBytes(signing);
            byte[] slotSecret = System.Text.Encoding.UTF8.GetBytes(slotPassword);
            var oldPolicy = updated;
            try
            {
                var delivery = verifier.PreparePasswordOwnerDelivery(login, Guid.Parse(volumeId), volume, shareTarget, ownerPassword, communicationPassword, ct);
                Assert.Equal(V8OwnerDeliveryResult.Shared, await verifier.SendOwnerDeliveryAsync(login, delivery, ct));
                var listed = Assert.Single((await slotWorkspace.ListAsync(ct: ct))!.Slots);
                Assert.Equal(1, listed.ActiveVolumes);
                Assert.True(slotWorkspace.CanEditActiveSlots && slotWorkspace.CanEditSlot(listed));
                await page.GetByRole(AriaRole.Button, new() { Name = "更新", Exact = true }).ClickAsync();
                await Assertions.Expect(page.Locator("#v8-slots-list")).ToContainTextAsync("1 / 4");
                await Assertions.Expect(editButton).ToBeEnabledAsync();
                await editButton.ClickAsync();
                await page.Locator("#v8-slots-edit-reviewed").WaitForAsync();
                await Screenshot("07-active-slot-reviewed");
                await ConfirmOwner();
                await Fill("#v8-slots-max", "3"); await Fill("#v8-slots-comm", signing);
                await page.Locator("#v8-slots-edit-submit").ClickAsync();
                await Assertions.Expect(page.Locator("#v8-slots-status")).ToContainTextAsync("署名済み内容を照合しました");
                updated = Assert.IsType<V8ReceiverSlotRegistration>(await slotWorkspace.ReadAsync(slotId, ct));
                Assert.Equal(3, updated.Policy.Generation); Assert.Equal(3, updated.Policy.MaxVolumes);
                Assert.Equal(oldPolicy.SlotEncryptionPublicKey, updated.SlotEncryptionPublicKey);
                Assert.Equal(oldPolicy.Policy.DerivationSalt, updated.Policy.DerivationSalt);
                Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await verifier.SendOwnerDeliveryAsync(login, delivery, ct));
                var recipient = verifier.BindReceiverSlots(own, Guid.Parse(deployment), verifiedPin);
                var bound = Assert.IsType<V8ReceiverSlotRegistration>(await verifier.ReadBoundReceivedPolicyAsync(recipient, Guid.Parse(volumeId), 1, updated, ct));
                Assert.Equal(2, bound.Policy.Generation); Assert.Equal(oldPolicy.PolicySignature, bound.PolicySignature);
                var recipientScope = new V8SlotGroupKeyScope(Guid.Parse(deployment), slotId, Guid.Parse(volumeId), stableOwner, 1, bound.Policy.Generation, V8SlotSignatures.GetPolicyDigest(bound.Policy));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                    await verifier.ReadReceivedKeyAsync(recipient, recipientScope, bound, verifiedPin, ct));
                var receivedNames = Assert.IsType<V8VerifiedNamespace>(await verifier.ListVerifiedReceiverNamespaceAsync(recipient, received, slotSecret, ct));
                var receivedEntry = Assert.Single(receivedNames.Entries, n => n.RelativePath == fileName);
                using var reader = await verifier.OpenRecipientPinnedFileAsync(recipient, received, Assert.IsType<V8PinnedReadScope>(receivedEntry.FileScope), receivedEntry.VerifiedMetadata!, slotSecret, ct);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                try
                {
                    for (long offset = 0; offset < reader.Length;)
                    {
                        int count = await reader.ReadAsync(offset, buffer, ct);
                        Assert.True(count > 0); hash.AppendData(buffer.AsSpan(0, count)); offset += count;
                    }
                    Assert.Equal(expectedSha, Convert.ToHexString(hash.GetHashAndReset()));
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
                await Screenshot("08-active-slot-updated");
                Console.WriteLine("V8_BROWSER_STANDARD_LOCAL_ACTIVE_EDIT_RETAINED_SIGNED_POLICY_FULL_RECIPIENT_SHA " + expectedSha);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ownerPassword);
                CryptographicOperations.ZeroMemory(communicationPassword);
                CryptographicOperations.ZeroMemory(slotSecret);
            }
            await page.GetByRole(AriaRole.Button, new() { Name = "ログアウト", Exact = true }).ClickAsync();
            await page.CloseAsync();
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            Assert.Equal(2, Directory.GetDirectories(backup).Length);
            await File.WriteAllTextAsync(Path.Combine(root, "native-proof.json"), JsonSerializer.Serialize(new { deployment, stableOwner, pin, volumeId, fileId, expectedSha, bytes = 1048589, directory = directoryName, source = fileName,
                slotId = updated.Policy.SlotId, slotGeneration = updated.Policy.Generation, slotMaxVolumes = updated.Policy.MaxVolumes,
                slotPolicySha = Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(updated.Policy)),
                slotKeySha = Convert.ToHexString(SHA256.HashData(updated.SlotEncryptionPublicKey)),
                slotSignatureSha = Convert.ToHexString(SHA256.HashData(updated.PolicySignature)),
                activeBoundGeneration = oldPolicy.Policy.Generation, activeBoundPolicySha = Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(oldPolicy.Policy)),
                activeBoundSignatureSha = Convert.ToHexString(SHA256.HashData(oldPolicy.PolicySignature)) }), ct);
            await V8NativeFirstSetupIndependentRestoreTests.VerifyClosedFixtureAsync(root);
            Console.WriteLine("V8_BROWSER_FIRST_SETUP_REAL_WASM_NORMAL_WRITE_INDEPENDENT_SHA " + expectedSha);
        }
        finally { if (child is not null) await child.DisposeAsync(); CryptographicOperations.ZeroMemory(certHash); Console.WriteLine("V8_BROWSER_FIRST_SETUP_ROOT=" + root); }

        static Dictionary<string,string> Parse(string value, bool first)
        {
            string prefix = "CistaNas__V8__StandardLocal__FirstSetup__";
            var allowed = (first ? new[]{prefix+"Enabled",prefix+"PreviousWritersStopped",prefix+"ConfirmNewLocations","CistaNas__V8__DeploymentId",prefix+"OwnerId",prefix+"OwnerFingerprint"} :
                new[]{prefix+"Enabled","CistaNas__V8__DeploymentId","CistaNas__V8__StandardLocal__VolumePins__0__VolumeId","CistaNas__V8__StandardLocal__VolumePins__0__OwnerId","CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"}).ToHashSet(StringComparer.Ordinal);
            var result = new Dictionary<string,string>(StringComparer.Ordinal);
            foreach (string line in value.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            { int eq = line.IndexOf('='); Assert.True(eq>0 && allowed.Remove(line[..eq])); result.Add(line[..eq], line[(eq+1)..]); }
            Assert.Empty(allowed); return result;
        }
        async Task<Fixture> Start(string stage, Dictionary<string,string>? exact)
        {
            var psi = new ProcessStartInfo("dotnet") { UseShellExecute=false, RedirectStandardOutput=true,
                RedirectStandardError=true, RedirectStandardInput=OperatingSystem.IsWindows(), CreateNoWindow=OperatingSystem.IsWindows(),
                WorkingDirectory=Path.GetDirectoryName(program)! };
            foreach(string k in psi.Environment.Keys.Where(k=>k.StartsWith("CistaNas__",StringComparison.OrdinalIgnoreCase)
                ||k.StartsWith("ConnectionStrings__",StringComparison.OrdinalIgnoreCase)||k.StartsWith("Kestrel__",StringComparison.OrdinalIgnoreCase)
                ||k.Equals("DOTNET_STARTUP_HOOKS",StringComparison.OrdinalIgnoreCase)).ToArray()) psi.Environment.Remove(k);
            if(OperatingSystem.IsWindows()) psi.Environment["DOTNET_STARTUP_HOOKS"]=typeof(V8StandardLocalFirstSetupBrowserTests).Assembly.Location;
            psi.ArgumentList.Add(program);var env=psi.Environment;
            env["ASPNETCORE_ENVIRONMENT"]=env["DOTNET_ENVIRONMENT"]="Production";env["ASPNETCORE_URLS"]=$"https://127.0.0.1:{port}";
            env["AllowedHosts"]="127.0.0.1";env["CistaNas__Network__SchemeMode"]="https-redirect";env["CistaNas__DataRoot"]=data;
            env["CistaNas__Database__Provider"]="sqlite";env["CistaNas__Database__ConnectionString"]=Path.Combine(data,"cista.db");env["CistaNas__Storage__Provider"]="local";
            env["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"]="false";env["CistaNas__Backup__Enabled"]="false";
            env["CistaNas__Jwt__SigningKey"]="synthetic-browser-fixture-jwt-over-32-bytes";env["CistaNas__V8__StandardLocal__BackupRoot"]=backup;
            if(stage=="normal"){env["Kestrel__Certificates__Default__Path"]=certPath;env["Kestrel__Certificates__Default__Password"]=certPassword;}
            else {const string s="CistaNas__V8__StandardLocal__FirstSetup__";env[s+"Enabled"]="true";env[s+"PreviousWritersStopped"]="true";env[s+"ConfirmNewLocations"]=stage=="stage1"?"true":"false";env[s+"LoopbackPort"]=port.ToString();env[s+"CertificatePath"]=certPath;env[s+"CertificatePassword"]=certPassword;}
            if(exact is not null)foreach(var (k,v) in exact)env[k]=v;
            return await Fixture.StartAsync(psi,origin,Path.Combine(root,stage+".log"),ct);
        }
    }

    private sealed class Fixture(Process child, ConcurrentQueue<string> lines, string log):IAsyncDisposable
    {
        private bool stopped;
        internal static async Task<Fixture> StartAsync(ProcessStartInfo psi,Uri origin,string log,CancellationToken ct)
        {
            var child=new Process{StartInfo=psi,EnableRaisingEvents=true};var lines=new ConcurrentQueue<string>();var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void Receive(string? line){if(line is null)return;lines.Enqueue(line);const string m="Now listening on: ";int i=line.IndexOf(m,StringComparison.Ordinal);if(i>=0&&Uri.TryCreate(line[(i+m.Length)..].Trim(),UriKind.Absolute,out var actual)&&actual.Host==origin.Host&&actual.Port==origin.Port&&actual.Scheme==origin.Scheme)ready.TrySetResult();}
            child.OutputDataReceived+=(_,e)=>Receive(e.Data);child.ErrorDataReceived+=(_,e)=>Receive(e.Data);child.Exited+=(_,_)=>ready.TrySetException(new IOException("fixture exited before ready"));
            Assert.True(child.Start());var fixture=new Fixture(child,lines,log);
            try{child.BeginOutputReadLine();child.BeginErrorReadLine();await ready.Task.WaitAsync(TimeSpan.FromSeconds(90),ct);return fixture;}
            catch{await fixture.DisposeAsync();throw;}
        }
        internal async Task StopAsync(CancellationToken ct)
        {
            Assert.False(child.HasExited);
            if(OperatingSystem.IsWindows()){await child.StandardInput.WriteLineAsync("CISTANAS_FIXTURE_STOP");await child.StandardInput.FlushAsync(ct);}
            else{using var signal=Process.Start(new ProcessStartInfo("kill"){ArgumentList={"-TERM",child.Id.ToString()},UseShellExecute=false})!;await signal.WaitForExitAsync(ct);Assert.Equal(0,signal.ExitCode);}
            await child.WaitForExitAsync(ct);child.WaitForExit();Assert.Equal(0,child.ExitCode);
            if(OperatingSystem.IsWindows())Assert.Contains("V8_STANDARD_WINDOWS_FIXTURE_GRACEFUL_STOP_REQUESTED",lines);
            stopped=true;await File.WriteAllLinesAsync(log,lines,ct);
        }
        public async ValueTask DisposeAsync(){try{if(!stopped&&!child.HasExited){child.Kill(entireProcessTree:true);await child.WaitForExitAsync();}if(!stopped)await File.WriteAllLinesAsync(log,lines);}finally{child.Dispose();}}
    }
}
#endif
