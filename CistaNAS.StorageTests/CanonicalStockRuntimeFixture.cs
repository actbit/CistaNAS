using CistaNAS.Shared;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>Actual stock Program normal HTTPS lifecycle for an independent,
/// prepared local canonical deployment. Linux CI sends graceful SIGTERM only
/// to the child it starts. No trust changes or real data.</summary>
internal static class CanonicalStockRuntimeFixture
{
    internal const string Guest = "operator-guest";
    internal const string GuestPassword = "Operator-guest9!";
    internal static async Task ExerciseAsync(string program, string root, string user,
        string oldPassword, string volume, byte[] original, Func<Task<string>>? rebindCopy = null,
        string? postgresConnection = null, string filename = "fixture.bin", string guest = Guest, string guestPassword = GuestPassword,
        bool legacyGuardOnly = false, Func<string, ServerVolumeCanonicalPairVerifier.CrashedClaim, Task<string>>? crashRecoveryCopy = null,
        Action<ProcessStartInfo>? configureStorage = null, IStorageProvider? runtimeStorage = null, string? runtimeMarker = null,
        IReadOnlyList<(string Volume, string Filename, byte[] Content)>? additionalFiles = null)
    {
        string activeRoot = root;
        Assert.True(OperatingSystem.IsLinux());
        const string next = "Operator-new-generation9!", created = "operator-runtime-created";
        byte[] second = new byte[4133];
        new Random(129).NextBytes(second);
        string certRoot = Directory.CreateTempSubdirectory("canonical-runtime-cert-").FullName;
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=CistaNAS isolated stock runtime CA", caKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
        using var leafKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var unsigned = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-2),
            DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        using var leaf = unsigned.CopyWithPrivateKey(leafKey);
        string certPath = Path.Combine(certRoot, "loopback.pfx");
        string certPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await File.WriteAllBytesAsync(certPath, leaf.Export(X509ContentType.Pfx, certPassword));
        string signing = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        try
        {
            if (legacyGuardOnly)
            {
                await using var legacy = await StartAsync();
                using var client = Client(legacy.Origin);
                string token = await LoginAsync(client, user, oldPassword, HttpStatusCode.OK)
                    ?? throw new IOException("No legacy fixture login token.");
                await MountAsync(client, token, volume, user, oldPassword, HttpStatusCode.OK);
                await AssertFileAsync(client, token, volume, filename, original);
                await PostAsync(client, token, $"/api/v1/volumes/{volume}/lock", null, HttpStatusCode.NoContent);
                await AssertBlockedAsync(client, token, oldPassword, next, PasswordRotationErrors.MigrationRequired);
                using (var unchanged = await SendAsync(client, HttpMethod.Get, "/api/v1/volumes", token, null))
                    Assert.Equal(HttpStatusCode.OK, unchanged.StatusCode);
                Assert.Null(await LoginAsync(client, user, next, HttpStatusCode.Unauthorized));
                string oldStillWorks = await LoginAsync(client, user, oldPassword, HttpStatusCode.OK)
                    ?? throw new IOException("Legacy original login was not retained.");
                await MountAsync(client, oldStillWorks, volume, user, oldPassword, HttpStatusCode.OK);
                await AssertFileAsync(client, oldStillWorks, volume, filename, original);
                await legacy.StopAsync(expectCanonical: false);
                Console.WriteLine("CANONICAL_WRAP_ACTUAL_LEGACY_GUARD HTTPS MIGRATION_REQUIRED_409 OLD_JWT_LOGIN_WRAP_RETAINED NEW_LOGIN_REFUSED FULL_SHA");
                return;
            }
            await using (var first = await StartAsync())
            {
                await AssertDuplicateRefusedAsync();
                using var client = Client(first.Origin);
                string oldToken = await LoginAsync(client, user, oldPassword, HttpStatusCode.OK)
                    ?? throw new IOException("No fixture token.");
                await MountAsync(client, oldToken, volume, user, oldPassword, HttpStatusCode.OK);
                await AssertFileAsync(client, oldToken, volume, filename, original);
                await AssertBlockedAsync(client, oldToken, oldPassword, next, PasswordRotationErrors.LockRequired);
                await PostAsync(client, oldToken, $"/api/v1/volumes/{volume}/lock", null, HttpStatusCode.NoContent);
                await PostAsync(client, oldToken, "/api/v1/auth/change-password", new { oldPassword, newPassword = next }, HttpStatusCode.OK);
                using (var stale = await SendAsync(client, HttpMethod.Get, "/api/v1/volumes", oldToken, null))
                    Assert.Equal(HttpStatusCode.Unauthorized, stale.StatusCode);
                Assert.Null(await LoginAsync(client, user, oldPassword, HttpStatusCode.Unauthorized));
                string token = await LoginAsync(client, user, next, HttpStatusCode.OK) ?? throw new IOException("No new token.");
                await MountAsync(client, token, volume, user, oldPassword, HttpStatusCode.BadRequest);
                await MountAsync(client, token, volume, user, next, HttpStatusCode.OK);
                await AssertFileAsync(client, token, volume, filename, original);
                await AssertAdditionalAsync(client, token);

                await PostAsync(client, token, "/api/v1/volumes", new { name = created, username = user, password = next, encrypted = true }, HttpStatusCode.Created);
                using (var written = await SendAsync(client, HttpMethod.Post, $"/api/v1/files/{created}/fixture.bin", token, new ByteArrayContent(second)))
                    written.EnsureSuccessStatusCode();
                await AssertFileAsync(client, token, created, "fixture.bin", second);
                await PostAsync(client, token, $"/api/v1/volumes/{created}/lock", null, HttpStatusCode.NoContent);
                await PostAsync(client, token, $"/api/v1/volumes/{created}/grant",
                    new { targetUsername = guest, targetPassword = guestPassword, granterPassword = next }, HttpStatusCode.OK);
                string guestToken = await LoginAsync(client, guest, guestPassword, HttpStatusCode.OK)
                    ?? throw new IOException("No guest token.");
                await MountAsync(client, guestToken, created, guest, guestPassword, HttpStatusCode.OK);
                await AssertFileAsync(client, guestToken, created, "fixture.bin", second);
                await PostAsync(client, token, $"/api/v1/volumes/{created}/lock", null, HttpStatusCode.NoContent);
                await PostAsync(client, token, $"/api/v1/volumes/{created}/revoke", new { targetUsername = guest }, HttpStatusCode.OK);
                using (var revoked = await SendAsync(client, HttpMethod.Get, $"/api/v1/files/{created}/fixture.bin", guestToken, null))
                    Assert.Equal(HttpStatusCode.Forbidden, revoked.StatusCode);
                // First volume remains mounted; stock shutdown must drain
                // requests, volume IO, hosted services and both claims.
                await first.StopAsync();
            }
            await AssertClosedAsync();
            await using (var reopened = await StartAsync())
            {
                using var client = Client(reopened.Origin);
                Assert.Null(await LoginAsync(client, user, oldPassword, HttpStatusCode.Unauthorized));
                var token = await LoginAsync(client, user, next, HttpStatusCode.OK) ?? throw new IOException("No restart token.");
                await MountAsync(client, token, volume, user, next, HttpStatusCode.OK);
                await MountAsync(client, token, created, user, next, HttpStatusCode.OK);
                await AssertFileAsync(client, token, volume, filename, original);
                await AssertFileAsync(client, token, created, "fixture.bin", second);
                await AssertAdditionalAsync(client, token);
                await reopened.StopAsync();
            }
            await AssertClosedAsync();
            string providerMarker = runtimeMarker ?? (postgresConnection is null ? "CANONICAL_WRAP_ACTUAL_STOCK_RUNTIME" : "CANONICAL_WRAP_ACTUAL_STOCK_RUNTIME_PG_LOCAL");
            Console.WriteLine(providerMarker + " HTTPS OLD_JWT_LOGIN_WRAP_REFUSED NEW_LOGIN_FULL_SHA CREATE_WRITE GRANT_REVOKE SECOND_PROCESS_REFUSED DRAIN_RESTART_FULL_SHA");
            if (additionalFiles is { Count: 3 })
                Console.WriteLine(providerMarker + " FOUR_ORIGINAL_FILES_FULL_SHA ROTATION_AND_RESTART");
            if (rebindCopy is null) return;
            activeRoot = await rebindCopy();
            await AssertClosedAsync();
            await using (var restored = await StartAsync())
            {
                using var client = Client(restored.Origin);
                string token = await LoginAsync(client, user, next, HttpStatusCode.OK)
                    ?? throw new IOException("No independently restored login token.");
                await MountAsync(client, token, volume, user, next, HttpStatusCode.OK);
                await MountAsync(client, token, created, user, next, HttpStatusCode.OK);
                await AssertFileAsync(client, token, volume, filename, original);
                await AssertFileAsync(client, token, created, "fixture.bin", second);
                await restored.StopAsync();
            }
            await AssertClosedAsync();
            Console.WriteLine("CANONICAL_WRAP_ACTUAL_STOCK_REBOUND_RESTORE NEW_STORAGE_NEW_DEPLOYMENT HTTPS LOGIN TWO_FILES_FULL_SHA DRAIN_RELEASE");
            if (crashRecoveryCopy is null) return;
            byte[] committed = new byte[8193];
            new Random(177).NextBytes(committed);
            await using (var crashing = await StartAsync())
            {
                using var client = Client(crashing.Origin);
                string token = await LoginAsync(client, user, next, HttpStatusCode.OK)
                    ?? throw new IOException("No crash-fixture login token.");
                await MountAsync(client, token, created, user, next, HttpStatusCode.OK);
                using (var write = await SendAsync(client, HttpMethod.Post,
                    $"/api/v1/files/{created}/committed-before-crash.bin", token, new ByteArrayContent(committed)))
                    write.EnsureSuccessStatusCode();
                await AssertFileAsync(client, token, created, "committed-before-crash.bin", committed);
                await crashing.CrashAsync();
            }
            var abandoned = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(new LocalStorageProvider(activeRoot), default);
            Assert.NotNull(abandoned);
            Guid writer = Assert.IsType<Guid>(abandoned!.State.WriterId);
            var crashedClaim = new ServerVolumeCanonicalPairVerifier.CrashedClaim(abandoned.State.DeploymentId, writer, abandoned.State.Revision);
            activeRoot = await crashRecoveryCopy(activeRoot, crashedClaim);
            await AssertClosedAsync();
            await using (var recovered = await StartAsync())
            {
                using var client = Client(recovered.Origin);
                string token = await LoginAsync(client, user, next, HttpStatusCode.OK)
                    ?? throw new IOException("No independently recovered login token.");
                await MountAsync(client, token, volume, user, next, HttpStatusCode.OK);
                await MountAsync(client, token, created, user, next, HttpStatusCode.OK);
                await AssertFileAsync(client, token, volume, filename, original);
                await AssertFileAsync(client, token, created, "fixture.bin", second);
                await AssertFileAsync(client, token, created, "committed-before-crash.bin", committed);
                await recovered.StopAsync();
            }
            await AssertClosedAsync();
            Console.WriteLine("CANONICAL_WRAP_ACTUAL_STOCK_CRASH_RECOVERY COMMITTED_SAVE THREE_FILES_FULL_SHA NEW_DEPLOYMENT DRAIN_RELEASE");
        }
        finally { Directory.Delete(certRoot, true); }

        ProcessStartInfo Configuration()
        {
            var start = new ProcessStartInfo("dotnet")
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(program)! };
            start.ArgumentList.Add(program);
            start.Environment["ASPNETCORE_URLS"] = "https://127.0.0.1:0";
            start.Environment["AllowedHosts"] = "127.0.0.1";
            start.Environment["Kestrel__Certificates__Default__Path"] = certPath;
            start.Environment["Kestrel__Certificates__Default__Password"] = certPassword;
            start.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
            start.Environment["CistaNas__DataRoot"] = activeRoot;
            start.Environment["CistaNas__Database__Provider"] = postgresConnection is null ? "sqlite" : "postgresql";
            start.Environment["CistaNas__Database__ConnectionString"] = postgresConnection ?? Path.Combine(activeRoot, "test.db");
            start.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = legacyGuardOnly ? "false" : "true";
            start.Environment["CistaNas__Storage__Provider"] = "local";
            start.Environment["CistaNas__Backup__Enabled"] = "false";
            start.Environment["CistaNas__Jwt__SigningKey"] = signing;
            // Keep the test focused on actual auth behavior without depending
            // on elapsed wall-clock time across requests from one loopback IP.
            start.Environment["CistaNas__Auth__AuthRateLimitPerMinute"] = "30";
            configureStorage?.Invoke(start);
            return start;
        }

        async Task<StockProcess> StartAsync()
        {
            var process = new Process { StartInfo = Configuration(), EnableRaisingEvents = true };
            var logs = new ConcurrentQueue<string>();
            var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
            void Receive(string? line)
            {
                if (line is null) return;
                logs.Enqueue(line);
                const string prefix = "Now listening on: ";
                var index = line.IndexOf(prefix, StringComparison.Ordinal);
                if (index >= 0 && Uri.TryCreate(line[(index + prefix.Length)..].Trim(), UriKind.Absolute, out var url)
                    && url.Scheme == "https" && url.Host == "127.0.0.1")
                    ready.TrySetResult(url);
            }
            process.OutputDataReceived += (_, e) => Receive(e.Data);
            process.ErrorDataReceived += (_, e) => Receive(e.Data);
            process.Exited += (_, _) => ready.TrySetException(new IOException("Stock canonical process exited before readiness."));
            bool started = false;
            try
            {
                started = process.Start();
                Assert.True(started);
                process.BeginOutputReadLine(); process.BeginErrorReadLine();
                var uri = await ready.Task.WaitAsync(TimeSpan.FromSeconds(90));
                if (runtimeMarker == "CANONICAL_WRAP_ACTUAL_STOCK_RUNTIME_PG_SEAWEED")
                    Assert.Contains(logs, line => line.Contains("CANONICAL_WRAP_COMPATIBLE_ADMISSION_PROBE_QUALIFIED V8_IMMUTABLE_DISABLED", StringComparison.Ordinal));
                return new StockProcess(process, logs, uri);
            }
            catch
            {
                if (started && !process.HasExited) process.Kill(entireProcessTree: true);
                process.Dispose();
                throw new IOException("Stock canonical listener failed: " + string.Join("\n", logs.TakeLast(12)));
            }
        }

        async Task AssertDuplicateRefusedAsync()
        {
            using var child = Process.Start(Configuration()) ?? throw new IOException("No duplicate child.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var output = child.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = child.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await child.WaitForExitAsync(timeout.Token);
                Assert.NotEqual(0, child.ExitCode);
                string text = (await output) + (await error);
                Assert.Contains("no admitted writer", text, StringComparison.OrdinalIgnoreCase);
            }
            finally { if (!child.HasExited) child.Kill(entireProcessTree: true); }
        }

        async Task AssertAdditionalAsync(HttpClient client, string token)
        {
            if (additionalFiles is null) return;
            foreach (string extraVolume in additionalFiles.Select(x => x.Volume).Distinct(StringComparer.Ordinal))
                if (extraVolume != volume)
                    await MountAsync(client, token, extraVolume, user, next, HttpStatusCode.OK);
            foreach (var row in additionalFiles)
                await AssertFileAsync(client, token, row.Volume, row.Filename, row.Content);
        }

        HttpClient Client(Uri origin)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag
            };
            policy.CustomTrustStore.Add(ca);
            var handler = new SocketsHttpHandler { UseProxy = false };
            handler.SslOptions.CertificateChainPolicy = policy;
            return new HttpClient(handler) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(60) };
        }

        async Task AssertClosedAsync()
        {
            IStorageProvider storage = runtimeStorage ?? new LocalStorageProvider(activeRoot);
            var state = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(storage, default);
            Assert.NotNull(state);
            Assert.Null(state!.State.WriterId);
            if (postgresConnection is null)
            {
                await using var sqlite = new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = Path.Combine(activeRoot, "test.db"), Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ConnectionString);
                await sqlite.OpenAsync();
                await using var query = sqlite.CreateCommand();
                query.CommandText = "SELECT COUNT(*) FROM ServerVolumeCanonicalDeployments WHERE WriterId IS NULL";
                Assert.Equal(1L, await query.ExecuteScalarAsync());
            }
            else
            {
                await using var pg = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(postgresConnection) { Pooling = false }.ConnectionString);
                await pg.OpenAsync();
                await using var query = new NpgsqlCommand("SELECT COUNT(*) FROM \"ServerVolumeCanonicalDeployments\" WHERE \"WriterId\" IS NULL", pg);
                Assert.Equal(1L, await query.ExecuteScalarAsync());
            }
        }
    }

    private static async Task<string?> LoginAsync(HttpClient client, string username, string password, HttpStatusCode expected)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/v1/auth/login", null, JsonContent.Create(new { username, password }));
        Assert.Equal(expected, response.StatusCode);
        if (expected != HttpStatusCode.OK) return null;
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return json.RootElement.GetProperty("accessToken").GetString();
    }

    private static async Task AssertBlockedAsync(HttpClient client, string token, string oldPassword,
        string newPassword, string code)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/v1/auth/change-password", token,
            JsonContent.Create(new { oldPassword, newPassword }));
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        Assert.Equal(code, json.RootElement.GetProperty("code").GetString());
        Assert.Equal(PasswordRotationErrors.MessageFor(code), json.RootElement.GetProperty("error").GetString());
    }

    private static Task MountAsync(HttpClient client, string token, string name, string username,
        string password, HttpStatusCode expected)
        => PostAsync(client, token, $"/api/v1/volumes/{name}/mount", new { name, username, password }, expected);

    private static async Task PostAsync(HttpClient client, string token, string path, object? body, HttpStatusCode expected)
    {
        using var response = await SendAsync(client, HttpMethod.Post, path, token, body is null ? null : JsonContent.Create(body));
        Assert.Equal(expected, response.StatusCode);
    }
    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path,
        string? token, HttpContent? body)
    {
        using var request = new HttpRequestMessage(method, path) { Content = body };
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }
    private static async Task AssertFileAsync(HttpClient client, string token, string volume, string filename, byte[] expected)
    {
        using var response = await SendAsync(client, HttpMethod.Get, $"/api/v1/files/{volume}/{filename}", token, null);
        response.EnsureSuccessStatusCode();
        byte[] bytes = await response.Content.ReadAsByteArrayAsync();
        Assert.Equal(expected.Length, bytes.Length);
        Assert.Equal(SHA256.HashData(expected), SHA256.HashData(bytes));
    }

    private sealed class StockProcess(Process process, ConcurrentQueue<string> logs, Uri origin) : IAsyncDisposable
    {
        internal Uri Origin => origin;
        internal async Task StopAsync(bool expectCanonical = true)
        {
            Assert.False(process.HasExited);
            var start = new ProcessStartInfo("kill") { UseShellExecute = false };
            start.ArgumentList.Add("-TERM"); start.ArgumentList.Add(process.Id.ToString(System.Globalization.CultureInfo.InvariantCulture));
            using var signal = Process.Start(start) ?? throw new IOException("Could not signal isolated child.");
            await signal.WaitForExitAsync();
            Assert.Equal(0, signal.ExitCode);
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
            process.WaitForExit(); // drain async output
            Assert.Equal(0, process.ExitCode);
            if (expectCanonical)
                Assert.Contains(logs, line => line.Contains("CANONICAL_WRAP_RUNTIME_DRAIN_RELEASE", StringComparison.Ordinal));
        }

        internal async Task CrashAsync()
        {
            Assert.False(process.HasExited);
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            process.WaitForExit();
            Assert.NotEqual(0, process.ExitCode);
            Assert.DoesNotContain(logs, line => line.Contains("CANONICAL_WRAP_RUNTIME_DRAIN_RELEASE", StringComparison.Ordinal));
        }

        public async ValueTask DisposeAsync()
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            }
            process.Dispose();
        }
    }
}
