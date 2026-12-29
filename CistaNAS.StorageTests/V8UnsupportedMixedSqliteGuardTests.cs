using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Tests;
using CistaNAS.Web.Services;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>
/// SQLite/local is not a supported mixed writer deployment. Verify that
/// genuine stock startup rejects it before touching an existing V7 volume,
/// including the two incomplete location configurations. Prove the existing
/// data through a separate, ordinary V7 server on a stopped copy.
/// </summary>
public sealed class V8UnsupportedMixedSqliteGuardTests
{
    [Fact]
    public async Task StockSqliteMixedProfileRefusesBeforeChangesAndOrdinaryV7CopyRestores()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_MIXED_GUARD") != "1") return;
        Assert.True(OperatingSystem.IsLinux()
            && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        var ct = timeout.Token;
        const string user = "mixed-sqlite-synthetic", login = "Synthetic-login9!", groupName = "sqlite-v7-guard";
        const string volumePassword = "Synthetic-volume9!", name = "guard-existing.bin";
        string root = Directory.CreateTempSubdirectory("qa-v8-unsupported-mixed-").FullName;
        string live = Path.Combine(root, "live"), copy = Path.Combine(root, "independent");
        byte[] key = RandomNumberGenerator.GetBytes(32), data = new byte[1048576 + 17];
        new Random(127128).NextBytes(data);
        string signing = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        string sha = cert.GetCertHashString(HashAlgorithmName.SHA256);
        string pfx = Path.Combine(root, "loopback.pfx"), certPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await File.WriteAllBytesAsync(pfx, cert.Export(X509ContentType.Pfx, certPassword), ct);
        try
        {
            var seed = TestHelper.BuildTestServices(existingDataRoot: live, applySqliteMigrations: true);
            await using (var provider = (ServiceProvider)seed.sp)
            {
                using var scope = provider.CreateScope();
                await scope.ServiceProvider.GetRequiredService<AccountService>().CreateUserAsync(user, login);
            }
            string volume = "", id = "";
            await StockAsync(live, async api =>
            {
                await api.CreateGroupAsync(groupName);
                byte[] salt = RandomNumberGenerator.GetBytes(16);
                byte[] kek = E2eeCrypto.DeriveKek(user, volumePassword, salt, 600000);
                try
                {
                    var (nonce, cipher, tag) = E2eeCrypto.WrapMasterKey(key, kek);
                    var created = await api.CreateV7GroupVolumeAsync(groupName, nonce, cipher, tag, salt,
                        KdfInfo.LegacyPbkdf2(600000), ct: ct);
                    Assert.True(created.RequiresV7GroupTransport && created.UsesChaCha20Chunks);
                    volume = created.Name;
                }
                finally { CryptographicOperations.ZeroMemory(kek); }
                await api.MountV7GroupAsync(groupName, ct);
                byte[] fileSalt = RandomNumberGenerator.GetBytes(16), fileKey = E2eeCrypto.DeriveFileKey(key, fileSalt);
                try
                {
                    byte[][] chunks = [
                        E2eeCrypto.EncryptChunk(data.AsSpan(0, 1048576).ToArray(), fileKey, 0, fileSalt, true,
                            algorithm: E2eeCrypto.ChunkAlgorithm(true)),
                        E2eeCrypto.EncryptChunk(data.AsSpan(1048576).ToArray(), fileKey, 1, fileSalt, false,
                            algorithm: E2eeCrypto.ChunkAlgorithm(true))];
                    long length = chunks.Sum(b => (long)b.Length);
                    var (createdId, lease) = await api.CreateFileAsync(volume, E2eeCrypto.EncryptFilename(name, key), length, chunks.Length);
                    id = createdId;
                    try
                    {
                        for (int i = 0; i < chunks.Length; i++) await api.UploadChunkAsync(volume, id, i, chunks[i], lease);
                        var stage = await api.ListEntriesAsync(volume, ct);
                        await api.FinalizeFileAsync(volume, id, length, lease, chunks.Length, stage.Revision);
                    }
                    finally { await api.ReleaseWriteLeaseAsync(volume, id, lease); }
                }
                finally { CryptographicOperations.ZeroMemory(fileKey); }
                await ReadExactAsync(api);
            });
            string[] before = Manifest(live);
            Assert.Contains(before, x => x.StartsWith("test.db|", StringComparison.Ordinal));
            Assert.Contains(before, x => x.StartsWith(volume + "/", StringComparison.Ordinal));
            foreach (string missing in new[] { "NEITHER", "V7_LOCATION", "V8_LOCATION" })
            {
                var spec = Config(live);
                const string mode = "CistaNas__V8__NormalPostgreSqlWriteServing__";
                foreach (string option in new[] { "Enabled", "PreviousWritersStopped", "RequireSignedVolumeCreationProofs",
                    "ExistingVolumeControlPlaneEnabled", "DynamicSignedVolumeCreationEnabled", "MixedLegacy__Enabled" })
                    spec.Environment[mode + option] = "true";
                spec.Environment[mode + "MixedLegacy__V8BucketOrContainer"] = missing == "V8_LOCATION" ? "" : "synthetic-v8";
                spec.Environment[mode + "MixedLegacy__V8PathPrefix"] = "synthetic/v8";
                spec.Environment[mode + "MixedLegacy__VerificationMaxBytes"] = "67108864";
                spec.Environment["CistaNas__Storage__BucketOrContainer"] = missing == "V7_LOCATION" ? "" : "synthetic-v7";
                using var host = Process.Start(spec) ?? throw new IOException("Could not start isolated stock server.");
                try
                {
                    Task<string> stdout = host.StandardOutput.ReadToEndAsync(ct);
                    Task<string> stderr = host.StandardError.ReadToEndAsync(ct);
                    await host.WaitForExitAsync(ct);
                    string log = (await stdout) + (await stderr);
                    Assert.NotEqual(0, host.ExitCode);
                    Assert.DoesNotContain("Now listening on:", log, StringComparison.Ordinal);
                    Assert.Contains("Mixed V7/V8 requires strict PostgreSQL with explicit distinct S3 buckets and V8 prefix.", log, StringComparison.Ordinal);
                    Assert.Equal(before, Manifest(live));
                    Console.WriteLine($"V8_RISK_SQLITE_MIXED_UNSUPPORTED CONFIG={missing} STOCK_STARTUP_REFUSED NO_LISTENER DB_AND_ALL_FILES_BYTES_EXACT");
                }
                finally { if (!host.HasExited) { host.Kill(entireProcessTree: true); await host.WaitForExitAsync(); } }
            }
            Directory.CreateDirectory(copy);
            foreach (string file in Directory.EnumerateFiles(live, "*", SearchOption.AllDirectories))
            {
                string target = Path.Combine(copy, Path.GetRelativePath(live, file));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(file, target);
            }
            Assert.Equal(before, Manifest(copy));
            await StockAsync(copy, async api =>
            {
                await api.MountV7GroupAsync(groupName, ct);
                var wrap = await api.GetV7GroupE2eeKeyAsync(groupName, ct);
                byte[] kek = E2eeCrypto.DeriveKek(user, volumePassword, wrap.KdfSalt, wrap.KdfIterations);
                try
                {
                    byte[] recovered = E2eeCrypto.UnwrapMasterKey(wrap.WrappedNonce, wrap.WrappedCiphertext, wrap.WrappedTag, kek);
                    try { Assert.Equal(key, recovered); }
                    finally { CryptographicOperations.ZeroMemory(recovered); }
                }
                finally { CryptographicOperations.ZeroMemory(kek); }
                await ReadExactAsync(api);
            });
            Assert.Equal(before, Manifest(live));
            Console.WriteLine($"V8_RISK_SQLITE_MIXED_UNSUPPORTED INDEPENDENT_ORDINARY_V7 FULL_SHA={Convert.ToHexString(SHA256.HashData(data))} SOURCE_DB_AND_ALL_FILES_EXACT");

            async Task ReadExactAsync(CistaNasApiClient api)
            {
                var entry = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, e => e.FileId == id);
                Assert.Equal(name, E2eeCrypto.DecryptFilename(entry.EncryptedName, key));
                Assert.Equal(2, entry.ChunkCount);
                using var output = new MemoryStream();
                byte[]? fileSalt = null, fileKey = null;
                try
                {
                    for (int i = 0; i < entry.ChunkCount; i++)
                    {
                        var chunk = await api.DownloadChunkAsync(volume, id, i, ct, contentGeneration: entry.ContentGeneration);
                        if (i == 0) { fileSalt = chunk.Data.AsSpan(0, 16).ToArray(); fileKey = E2eeCrypto.DeriveFileKey(key, fileSalt); }
                        byte[] plain = E2eeCrypto.DecryptChunk(chunk.Data, fileKey!, i, fileSalt!, chunk.Revision, E2eeCrypto.ChunkAlgorithm(true));
                        await output.WriteAsync(plain, ct);
                        CryptographicOperations.ZeroMemory(plain);
                    }
                    Assert.Equal(data, output.ToArray());
                }
                finally { if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey); }
            }

            ProcessStartInfo Config(string instance)
            {
                var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(program)! };
                spec.ArgumentList.Add(program);
                spec.Environment["ASPNETCORE_URLS"] = "https://127.0.0.1:0";
                spec.Environment["AllowedHosts"] = "127.0.0.1";
                spec.Environment["Kestrel__Certificates__Default__Path"] = pfx;
                spec.Environment["Kestrel__Certificates__Default__Password"] = certPassword;
                spec.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
                spec.Environment["CistaNas__DataRoot"] = instance;
                spec.Environment["CistaNas__Database__Provider"] = "sqlite";
                spec.Environment["CistaNas__Database__ConnectionString"] = Path.Combine(instance, "test.db");
                spec.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
                spec.Environment["CistaNas__Storage__Provider"] = "local";
                spec.Environment["CistaNas__Storage__VolumeDataPath"] = instance;
                spec.Environment["CistaNas__Volume__ChunkStorage"] = "auto";
                spec.Environment["CistaNas__Backup__Enabled"] = "false";
                spec.Environment["CistaNas__Jwt__SigningKey"] = signing;
                spec.Environment["CistaNas__V7__Enabled"] = "true";
                return spec;
            }
            async Task StockAsync(string instance, Func<CistaNasApiClient, Task> body)
            {
                using var host = new Process { StartInfo = Config(instance), EnableRaisingEvents = true };
                var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
                void Observe(string? line)
                {
                    if (line is null) return;
                    const string prefix = "Now listening on: ";
                    int pos = line.IndexOf(prefix, StringComparison.Ordinal);
                    if (pos >= 0 && Uri.TryCreate(line[(pos + prefix.Length)..].Trim(), UriKind.Absolute, out var url)
                        && url.Scheme == "https" && url.Host == "127.0.0.1") ready.TrySetResult(url);
                }
                host.OutputDataReceived += (_, e) => Observe(e.Data);
                host.ErrorDataReceived += (_, e) => Observe(e.Data);
                host.Exited += (_, _) => ready.TrySetException(new IOException("Ordinary V7 stock server exited before readiness."));
                Assert.True(host.Start());
                host.BeginOutputReadLine(); host.BeginErrorReadLine();
                try
                {
                    Uri origin = await ready.Task.WaitAsync(ct);
                    using var http = new HttpClient(new HttpClientHandler { UseProxy = false,
                        ServerCertificateCustomValidationCallback = (_, c, _, _) => c is not null && c.GetCertHashString(HashAlgorithmName.SHA256) == sha })
                        { BaseAddress = origin };
                    var api = new CistaNasApiClient(http);
                    api.SetToken(await api.LoginAsync(user, login, ct));
                    await body(api);
                    await V8SignedNamespaceRestoreTests.StopStockPgProcessAsync(host, ct);
                }
                finally { if (!host.HasExited) { host.Kill(entireProcessTree: true); await host.WaitForExitAsync(); } }
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); Directory.Delete(root, true); }
    }

    private static string[] Manifest(string root)
        => Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Select(file => { using var input = File.OpenRead(file);
                return Path.GetRelativePath(root, file).Replace('\\', '/') + "|" + input.Length + "|" + Convert.ToHexString(SHA256.HashData(input)); })
            .Order(StringComparer.Ordinal).ToArray();
}
