using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

internal static class V8StockFirstOwnerQualification
{
    internal static async Task<byte[]> RegisterAsync(string program, string root, AppDbContext source,
        IStorageProvider objects, Guid deployment, Guid volume, string owner, V8SlotSignerPin pin,
        string loginPassword, byte[] volumePassword, byte[] communicationPassword)
    {
        string runtime = Directory.CreateDirectory(Path.Combine(root, "first-owner-stock-runtime")).FullName;
        string certPath = Path.Combine(runtime, "fixture.pfx");
        string certificatePassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        await File.WriteAllBytesAsync(certPath, cert.Export(X509ContentType.Pfx, certificatePassword));
        string certSha = cert.GetCertHashString(HashAlgorithmName.SHA256);
        int port;
        using (var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
        { listener.Start(); port = ((IPEndPoint)listener.LocalEndpoint).Port; }
        var origin = new Uri($"https://127.0.0.1:{port}");
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var ct = deadline.Token;
        string jwtKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        ProcessStartInfo Configuration(string fingerprint)
        {
            var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(program)! };
            spec.ArgumentList.Add(program);
            spec.Environment["ASPNETCORE_URLS"] = origin.GetLeftPart(UriPartial.Authority);
            spec.Environment["AllowedHosts"] = "127.0.0.1";
            spec.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
            spec.Environment["CistaNas__DataRoot"] = runtime;
            spec.Environment["CistaNas__Database__Provider"] = "postgresql";
            spec.Environment["CistaNas__Database__ConnectionString"] = source.Database.GetConnectionString()!;
            spec.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
            spec.Environment["CistaNas__Storage__Provider"] = "s3";
            spec.Environment["CistaNas__Storage__BucketOrContainer"] = "paired-multi-fixture";
            spec.Environment["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
            spec.Environment["CistaNas__Storage__EndpointOverride"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!;
            spec.Environment["CistaNas__Storage__PathPrefix"] = "paired-multi/" + deployment.ToString("N");
            spec.Environment["CistaNas__Storage__EnableImmutableCreate"] = "true";
            spec.Environment["CistaNas__Backup__Enabled"] = "false";
            spec.Environment["CistaNas__Jwt__SigningKey"] = jwtKey;
            spec.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
            spec.Environment["AWS_ACCESS_KEY_ID"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
            spec.Environment["AWS_SECRET_ACCESS_KEY"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
            spec.Environment.Remove("AWS_SESSION_TOKEN");
            const string mode = "CistaNas__V8__FirstOwnerCommissionServing__";
            spec.Environment[mode + "Enabled"] = "true";
            spec.Environment[mode + "PreviousWritersStopped"] = "true";
            spec.Environment[mode + "CompatibleS3OptIn"] = "true";
            spec.Environment[mode + "OwnerId"] = owner;
            spec.Environment[mode + "OwnerFingerprint"] = fingerprint;
            spec.Environment[mode + "ListenAddress"] = "127.0.0.1";
            spec.Environment[mode + "ListenPort"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            spec.Environment[mode + "CertificatePath"] = certPath;
            spec.Environment[mode + "CertificatePassword"] = certificatePassword;
            return spec;
        }
        using (var wrong = Process.Start(Configuration(new string('0', 64))) ?? throw new IOException("Commission refusal process unavailable."))
        {
            try
            {
                var stdout = wrong.StandardOutput.ReadToEndAsync(ct); var stderr = wrong.StandardError.ReadToEndAsync(ct);
                await Task.WhenAll(wrong.WaitForExitAsync(ct), stdout, stderr);
                Assert.NotEqual(0, wrong.ExitCode);
                Assert.DoesNotContain("Now listening on:", await stdout);
                Assert.Contains("independent pin", (await stdout) + (await stderr));
            }
            finally { if (!wrong.HasExited) { wrong.Kill(entireProcessTree: true); await wrong.WaitForExitAsync(); } }
        }
        Assert.Empty(await source.V8VolumeAuthorities.AsNoTracking().ToArrayAsync(ct));
        using var host = new Process { StartInfo = Configuration(pin.Fingerprint) };
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Receive(string? line)
        { if (line?.Contains("Now listening on: " + origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal) == true) ready.TrySetResult(); }
        host.OutputDataReceived += (_, e) => Receive(e.Data);
        host.ErrorDataReceived += (_, e) => Receive(e.Data);
        Assert.True(host.Start()); host.BeginOutputReadLine(); host.BeginErrorReadLine();
        try
        {
            await ready.Task.WaitAsync(ct);
            HttpClientHandler Trust() => new() { AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, serverCert, _, _) => serverCert is not null && serverCert.GetCertHashString(HashAlgorithmName.SHA256) == certSha };
            using var http = new HttpClient(Trust()) { BaseAddress = origin };
            using var login = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = owner, password = loginPassword }, ct);
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            using var doc = JsonDocument.Parse(await login.Content.ReadAsByteArrayAsync(ct));
            string token = doc.RootElement.GetProperty("accessToken").GetString()!;
            using var client = new CistaNasV8SigningIdentityClient(origin, token, Trust());
            var own = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            Assert.True(client.IsFirstOwnerCommissioningSession);
            Assert.True(client.CanCreateSignedOwnerVolume);
            Assert.False(client.IsVerifiedNormalWriterSession);
            Assert.False(client.CanWriteExistingVolumeControlPlane);
            Assert.False(client.CanUsePasswordVault);
            Assert.True(await client.IsOwnerVolumeManagementAvailableAsync(own, ct));
            var bound = client.BindOwnerVolumes(own, deployment, pin);
            Assert.Empty((await client.ListOwnerVolumesAsync(bound, ct: ct))!.VolumeIds);
            var draft = client.PrepareSignedOwnerVolume(bound, volume, volumePassword, communicationPassword);
            http.DefaultRequestHeaders.Authorization = new("Bearer", token);
            using (var content = draft.CreateContent())
            {
                var signed = JsonSerializer.Deserialize<V8SignedOwnerVolumeBootstrap>(await content.ReadAsByteArrayAsync(ct), new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
                byte[] badSignature = signed.Proof.Signature.ToArray(); badSignature[0] ^= 1;
                using var refused = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/signed-creation", signed with { Proof = signed.Proof with { Signature = badSignature } }, ct);
                Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
                Assert.Empty(await source.V8VolumeAuthorities.AsNoTracking().ToArrayAsync(ct));
            }
            Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateSignedOwnerVolumeAsync(bound, draft, ct));
            Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await client.CreateSignedOwnerVolumeAsync(bound, draft, ct));
            var confirmed = await client.ConfirmCreatedSignedOwnerVolumeAsync(bound, draft, ct);
            var different = client.PrepareSignedOwnerVolume(bound, Guid.NewGuid(), volumePassword, communicationPassword);
            Assert.Equal(V8OwnerVolumeCreation.Conflict, await client.CreateSignedOwnerVolumeAsync(bound, different, ct));
            http.DefaultRequestHeaders.Authorization = new("Bearer", token);
            using var unsigned = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}", new { passwordWrap = confirmed.PasswordWrap }, ct);
            Assert.True(unsigned.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
            using var noSlots = await http.GetAsync("/api/v8/receiver-slots", ct);
            Assert.Equal(HttpStatusCode.NotFound, noSlots.StatusCode);
            using var noNames = await http.GetAsync($"/api/v8/owner/volumes/{volume:D}/namespace", ct);
            Assert.Equal(HttpStatusCode.NotFound, noNames.StatusCode);
            using var secondLogin = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = owner, password = loginPassword }, ct);
            Assert.Equal(HttpStatusCode.OK, secondLogin.StatusCode);
            using var secondToken = JsonDocument.Parse(await secondLogin.Content.ReadAsByteArrayAsync(ct));
            using var otherDevice = new CistaNasV8SigningIdentityClient(origin, secondToken.RootElement.GetProperty("accessToken").GetString()!, Trust());
            var secondIdentity = Assert.IsType<V8OwnSigningIdentity>(await otherDevice.GetOwnAsync(ct));
            var secondBinding = otherDevice.BindOwnerVolumes(secondIdentity, deployment, pin);
            var independentRead = Assert.IsType<V8OwnOwnerVolume>(await otherDevice.ReadOwnOwnerVolumeAsync(secondBinding, volume, ct));
            Assert.Equal(V8OwnerVolumeCreationVerification.WrapDigest(confirmed.PasswordWrap), V8OwnerVolumeCreationVerification.WrapDigest(independentRead.PasswordWrap));
            using var tamperedDevice = new CistaNasV8SigningIdentityClient(origin, secondToken.RootElement.GetProperty("accessToken").GetString()!, new TamperedProofReply(Trust()));
            var tamperedIdentity = Assert.IsType<V8OwnSigningIdentity>(await tamperedDevice.GetOwnAsync(ct));
            var tamperedScope = tamperedDevice.BindOwnerVolumes(tamperedIdentity, deployment, pin);
            await Assert.ThrowsAsync<InvalidDataException>(() => tamperedDevice.ReadOwnOwnerVolumeAsync(tamperedScope, volume, ct));
            using var material = V8OwnerPasswordBootstrap.Open(independentRead.Scope, independentRead.PasswordWrap, volumePassword);
            byte[] group = material.Borrow().ToArray();
            using var terminate = Process.Start(new ProcessStartInfo("kill") { UseShellExecute = false,
                ArgumentList = { "-TERM", host.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) } }) ?? throw new IOException("Fixture stop unavailable.");
            await terminate.WaitForExitAsync(ct); Assert.Equal(0, terminate.ExitCode);
            await host.WaitForExitAsync(ct); Assert.Equal(0, host.ExitCode);
            Assert.Single(await source.V8VolumeAuthorities.AsNoTracking().ToArrayAsync(ct));
            Assert.True(await new V8VolumeBootstrap(source).VerifyCreationProofAsync(deployment, volume, pin, ct));
            Assert.Empty(await source.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync(ct));
            Assert.Null(await V8WriterStorageAdmission.ReadAsync(objects, ct));
            Console.WriteLine("V8_PG_FIRST_OWNER_COMMISSION STOCK_HTTPS_IN_MEMORY_SIGNED_CREATE WRONG_PIN_REFUSED EXACT_REPLAY DIFFERENT_VOLUME_REFUSED NO_WRITER NO_CLIENT_FILE SECOND_LOGIN_SIGNED_READ TAMPERED_SIGNATURE_REFUSED");
            return group;
        }
        finally { if (!host.HasExited) { host.Kill(entireProcessTree: true); await host.WaitForExitAsync(); } }
    }
    // Synthetic response-only fault: actual server proof is left untouched.
    private sealed class TamperedProofReply(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = await base.SendAsync(request, ct);
            if (request.Method == HttpMethod.Get && request.RequestUri?.AbsolutePath.EndsWith("/signed-creation", StringComparison.Ordinal) == true && response.StatusCode == HttpStatusCode.OK)
            {
                using (response)
                {
                    var proof = await response.Content.ReadFromJsonAsync<V8SignedOwnerVolumeBootstrap>(cancellationToken: ct) ?? throw new InvalidDataException();
                    byte[] altered = proof.Proof.Signature.ToArray(); altered[0] ^= 1;
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(proof with { Proof = proof.Proof with { Signature = altered } }) };
                }
            }
            return response;
        }
    }
}
