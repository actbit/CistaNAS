using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8StandardLocalOrdinaryProgramFactAttribute : FactAttribute
{
    public V8StandardLocalOrdinaryProgramFactAttribute()
    {
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) || string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")))
            Skip = "Requires the real Program executable and isolated Linux or Windows graceful stop fixture.";
    }
}

public sealed class V8StandardLocalOrdinaryProgramTests
{
    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramReopensSignedVolumeAndWritesThreeGenerationsWithIndependentBackups()
        => VerifyAsync(namespaceMutations: false);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramMovesRenamesAndRemovesWithIndependentRetainedBackups()
        => VerifyAsync(namespaceMutations: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramPreservesV7GroupWritesDuringV8WritesAndIndependentRestarts()
        => VerifyAsync(namespaceMutations: false, v7Group: true);

    private static async Task VerifyAsync(bool namespaceMutations, bool v7Group = false)
    {
        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        var root = Directory.CreateTempSubdirectory("qa-v8-ordinary-standard-host-");
        var options = new CistaNasOptions { DataRoot = Path.Combine(root.FullName, "legacy") };
        var layout = V8StandardLocalStorageLayout.Resolve(options);
        var legacy = new LocalStorageProvider(layout.LegacyRoot, true);
        var objects = new LocalStorageProvider(layout.V8Root, true);
        string backups = Path.Combine(root.FullName, "standard-pairs");
        Directory.CreateDirectory(backups);
        const string owner = "qa-standard-program-owner", loginPassword = "synthetic-normal-login9!", name = "standard.bin";
        const string legacyName = "standard-legacy", legacyPassword = "synthetic-legacy-unlock9!";
        byte[] phrase = "synthetic standard program communication"u8.ToArray();
        byte[] password = "synthetic standard program volume key"u8.ToArray();
        byte[]? group = null;
        byte[] oldLegacy = [2, 5, 4, 1, 7];
        const string v7GroupName = "qa-standard-v7-group", v7Volume = "group__" + v7GroupName,
            v7Password = "synthetic-v7-volume-password", v7Name = "retained-v7.bin";
        byte[] v7Master = v7Group ? E2eeCrypto.GenerateMasterKey() : [];
        byte[] v7Oracle = v7Group ? Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 13 + 11)).ToArray() : [];
        string? v7FileId = null;
        Guid volume = Guid.NewGuid();
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var ct = deadline.Token;
        try
        {
            Guid deployment;
            V8IdentityEnrollment enrollment;
            V8SlotSignerPin pin;
            await using (var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={layout.DatabasePath};Pooling=False", b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options))
            {
                await db.Database.MigrateAsync(ct);
                var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(layout, legacy, objects, db, true, ct);
                deployment = claim.Active.DeploymentId;
                var account = new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant(),
                    SecurityStamp = Guid.NewGuid().ToString("N") };
                account.PasswordHash = new Argon2PasswordHasher(Options.Create(options)).HashPassword(account, loginPassword);
                db.Users.Add(account); await db.SaveChangesAsync(ct);
                enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
                pin = new(owner, enrollment.Card.Fingerprint);
                Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db).RegisterOwnAsync(deployment, owner, enrollment, ct));
                var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
                using var material = V8OwnerPasswordBootstrap.Create(scope, password);
                group = material.GroupKey.Borrow().ToArray();
                var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
                var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, layout, legacy, objects);
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db)
                    .CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed, ct));
                await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, layout, legacy, objects, db,
                    [new(new(deployment, volume, 1, 0), pin)], Path.Combine(backups, "initial"),
                    V8PairVerificationBudget.Default, ct);
            }

            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback); request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
            using var tls = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            string certPath = Path.Combine(root.FullName, "fixture.pfx"), certPassword = Guid.NewGuid().ToString("N");
            File.WriteAllBytes(certPath, tls.Export(X509ContentType.Pfx, certPassword));
            byte[] expectedCertHash = SHA256.HashData(tls.RawData);
            HttpClientHandler Trust() => new()
            {
                AllowAutoRedirect = false,
                // Exact fixture-generated certificate only, never a blanket TLS bypass.
                ServerCertificateCustomValidationCallback = (_, presented, _, errors) => presented is not null
                    && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
                    && CryptographicOperations.FixedTimeEquals(SHA256.HashData(presented.RawData), expectedCertHash),
            };

            byte[] oracle = Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 19 + 7)).ToArray();
            V8PinnedReadScope? previous = null;
            long catalog = 0;
            string? retainedCiphertextSet = null;
            int retainedObjects = 0;
            for (int phase = 1; phase <= (namespaceMutations ? 5 : 3); phase++)
            {
                if (phase is 2 or 3) oracle[^phase] ^= (byte)(0x20 + phase);
                var before = Directory.GetDirectories(backups).ToHashSet(StringComparer.Ordinal);
                var config = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = true, RedirectStandardInput = OperatingSystem.IsWindows(),
                    CreateNoWindow = OperatingSystem.IsWindows(), WorkingDirectory = Path.GetDirectoryName(program)! };
                // A test process must not inherit real server connection settings.
                foreach (string environmentKey in config.Environment.Keys.Where(candidate => candidate.StartsWith("CistaNas__", StringComparison.OrdinalIgnoreCase)
                    || candidate.StartsWith("ConnectionStrings__", StringComparison.OrdinalIgnoreCase)).ToArray())
                    config.Environment.Remove(environmentKey);
                // Windows needs an isolated graceful-stop signal: the test-only helper
                // observes the ordinary host lifetime and listens only on this child's
                // redirected stdin. No product endpoint, persistent setting or program
                // serving-profile override is introduced.
                if (OperatingSystem.IsWindows())
                    config.Environment["DOTNET_STARTUP_HOOKS"] = typeof(V8StandardLocalOrdinaryProgramTests).Assembly.Location;
                config.ArgumentList.Add(program);
                config.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                config.Environment["DOTNET_ENVIRONMENT"] = "Production";
                config.Environment["ASPNETCORE_URLS"] = "https://127.0.0.1:0";
                config.Environment["AllowedHosts"] = "127.0.0.1";
                config.Environment["Kestrel__Certificates__Default__Path"] = certPath;
                config.Environment["Kestrel__Certificates__Default__Password"] = certPassword;
                config.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
                config.Environment["CistaNas__DataRoot"] = layout.LegacyRoot;
                config.Environment["CistaNas__Database__Provider"] = "sqlite";
                config.Environment["CistaNas__Database__ConnectionString"] = layout.DatabasePath;
                config.Environment["CistaNas__Storage__Provider"] = "local";
                config.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
                config.Environment["CistaNas__Backup__Enabled"] = "false";
                config.Environment["CistaNas__Jwt__SigningKey"] = "synthetic-standard-program-jwt-fixture-over-32-bytes";
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__VolumeId"] = volume.ToString("D");
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__OwnerId"] = owner;
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"] = pin.Fingerprint;
                config.Environment["CistaNas__V8__StandardLocal__BackupRoot"] = backups;
                using var child = new Process { StartInfo = config, EnableRaisingEvents = true };
                var lines = new ConcurrentQueue<string>();
                var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
                void Receive(string? line)
                {
                    if (line is null) return;
                    lines.Enqueue(line);
                    const string prefix = "Now listening on: ";
                    int i = line.IndexOf(prefix, StringComparison.Ordinal);
                    if (i >= 0 && Uri.TryCreate(line[(i + prefix.Length)..].Trim(), UriKind.Absolute, out var origin)
                        && origin.Scheme == "https" && origin.Host == "127.0.0.1") ready.TrySetResult(origin);
                }
                child.OutputDataReceived += (_, e) => Receive(e.Data);
                child.ErrorDataReceived += (_, e) => Receive(e.Data);
                child.Exited += (_, _) => ready.TrySetException(new IOException("Ordinary standard Program exited before ready."));
                Assert.True(child.Start()); child.BeginOutputReadLine(); child.BeginErrorReadLine();
                try
                {
                    Uri origin = await ready.Task.WaitAsync(TimeSpan.FromSeconds(90), ct);
                    using var transport = new HttpClient(Trust()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(30) };
                    var api = new CistaNasApiClient(transport);
                    string token = await api.LoginAsync(owner, loginPassword, ct);
                    api.SetToken(token);
                    if (phase == 1)
                    {
                        await api.CreateVolumeAsync(legacyName, owner, legacyPassword, encrypted: true, ct: ct);
                        await api.UploadFileAsync(legacyName, "preserved.bin", oldLegacy);
                    }
                    else await api.MountVolumeAsync(legacyName, legacyPassword, ct);
                    Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == legacyName);
                    Assert.Equal(oldLegacy, await api.DownloadFileAsync(legacyName, "preserved.bin"));
                    if (v7Group)
                    {
                        if (phase == 1)
                        {
                            await api.CreateGroupAsync(v7GroupName);
                            byte[] salt = RandomNumberGenerator.GetBytes(16);
                            byte[] kek = E2eeCrypto.DeriveKek(owner, v7Password, salt, 600000);
                            (byte[] Nonce, byte[] Ciphertext, byte[] Tag) wrap;
                            try { wrap = E2eeCrypto.WrapMasterKey(v7Master, kek); }
                            finally { CryptographicOperations.ZeroMemory(kek); }
                            var v7 = await api.CreateV7GroupVolumeAsync(v7GroupName, wrap.Nonce, wrap.Ciphertext, wrap.Tag,
                                salt, KdfInfo.LegacyPbkdf2(600000), ct: ct);
                            Assert.Equal(v7Volume, v7.Name);
                            Assert.True(v7.RequiresV7GroupTransport && v7.UsesChaCha20Chunks);
                            await api.MountV7GroupAsync(v7GroupName, ct);
                            v7FileId = await WriteV7Async(api, v7Volume, v7Name, v7Master, v7Oracle, ct);
                        }
                        else
                        {
                            var v7 = Assert.Single(await api.ListVolumesAsync(ct), v => v.Name == v7Volume);
                            Assert.True(v7.RequiresV7GroupTransport && v7.UsesChaCha20Chunks);
                            await api.MountV7GroupAsync(v7GroupName, ct);
                        }
                        var wrapped = await api.GetV7GroupE2eeKeyAsync(v7GroupName, ct);
                        byte[] loginKek = E2eeCrypto.DeriveKek(owner, v7Password, wrapped.KdfSalt, wrapped.KdfIterations);
                        try
                        {
                            byte[] unlocked = E2eeCrypto.UnwrapMasterKey(wrapped.WrappedNonce, wrapped.WrappedCiphertext,
                                wrapped.WrappedTag, loginKek);
                            try { Assert.Equal(v7Master, unlocked); }
                            finally { CryptographicOperations.ZeroMemory(unlocked); }
                        }
                        finally { CryptographicOperations.ZeroMemory(loginKek); }
                        Assert.NotNull(v7FileId);
                        await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                    }
                    using var client = new CistaNasV8SigningIdentityClient(origin, token, Trust());
                    var own = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                    Assert.True(client.IsVerifiedNormalWriterSession && client.IsVerifiedMixedV8WriterSession && client.RequiresSignedOwnerVolumeProof);
                    Assert.False(client.IsExclusiveV8VolumeHome);
                    Assert.False(client.CanCreateSignedOwnerVolume);
                    var session = client.BindOwnerVolumes(own, deployment, pin);
                    var ownVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume, ct));
                    async Task<V8VerifiedNamespace> ListAsync()
                        => Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            enrollment.Card, volume, 1, group!, ct));
                    CistaNasV8SigningIdentityClient.NormalNamespaceSelection Select(V8VerifiedNamespace listed, string path)
                    {
                        var node = Assert.Single(listed.Entries.Where(e => e.RelativePath == path));
                        var mutation = Assert.IsType<V8AuthenticatedNamespaceRecord>(node.AuthenticatedName).Mutation;
                        return new(path, mutation.NodeId, mutation.NodeRevision, node.FileScope, listed.CatalogRevision);
                    }
                    async Task ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction action,
                        V8VerifiedNamespace current, string? source, string? destination)
                    {
                        var selection = source is null ? null : Select(current, source);
                        var prepared = await client.PrepareNormalNamespaceActionAsync(session, ownVolume, enrollment.Card,
                            action, selection, destination, password, phrase, ct, ct);
                        Assert.True(await prepared.ConfirmAsync(ct));
                        catalog++;
                    }
                    if (phase <= 3)
                    {
                        using var draft = await client.PrepareNormalOwnerStreamAsync(session, ownVolume, enrollment.Card, name,
                            oracle.Length, previous is null ? null : name, previous, catalog, password, phrase, ct, ct);
                        using var contents = new MemoryStream(oracle, writable: false);
                        var saved = await draft.SaveAsync(contents, ct);
                        Assert.Equal(phase, saved.ContentGeneration);
                        if (previous is not null) Assert.Equal(previous.File, saved.File);
                        previous = saved;
                        catalog++;
                        var ns = await ListAsync();
                        Assert.Equal(catalog, ns.CatalogRevision);
                        var entry = Assert.Single(ns.Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(saved, entry.FileScope);
                        using (var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved, entry.VerifiedMetadata!, group!, ct))
                            Assert.Equal(SHA256.HashData(oracle), await HashAsync(reader, ct));
                        if (namespaceMutations && phase == 3)
                        {
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.CreateDirectory, ns, null, "folder");
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            var dirBefore = Select(ns, "folder");
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Move, ns, name, "folder/" + name);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.DoesNotContain(ns.Entries, e => e.RelativePath == name);
                            Assert.Equal(saved, Select(ns, "folder/" + name).FileScope);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Move, ns, "folder", "renamed");
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.Equal(dirBefore.NodeId, Select(ns, "renamed").NodeId);
                            Assert.DoesNotContain(ns.Entries, e => e.RelativePath == "folder" || e.RelativePath.StartsWith("folder/"));
                            var moved = Assert.Single(ns.Entries.Where(e => e.RelativePath == "renamed/" + name));
                            Assert.Equal(saved, moved.FileScope);
                            using var movedReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved, moved.VerifiedMetadata!, group!, ct);
                            Assert.Equal(SHA256.HashData(oracle), await HashAsync(movedReader, ct));
                            Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_MOVE_FILE_AND_DIRECTORY CATALOG={catalog} GENERATION={saved.ContentGeneration} FULL_SHA={Convert.ToHexString(SHA256.HashData(oracle))}");
                        }
                    }
                    else
                    {
                        Assert.NotNull(previous);
                        var ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                        if (phase == 4)
                        {
                            var moved = Assert.Single(ns.Entries.Where(e => e.RelativePath == "renamed/" + name));
                            Assert.Equal(previous, moved.FileScope);
                            using (var reopened = await client.OpenVerifiedOwnerPinnedFileAsync(session, previous!, moved.VerifiedMetadata!, group!, ct))
                                Assert.Equal(SHA256.HashData(oracle), await HashAsync(reopened, ct));
                            var nonempty = Select(ns, "renamed");
                            await Assert.ThrowsAsync<InvalidDataException>(() => client.PrepareNormalNamespaceActionAsync(session,
                                ownVolume, enrollment.Card, CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove,
                                nonempty, null, password, phrase, ct, ct));
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove, ns, "renamed/" + name, null);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.Single(ns.Entries); Assert.Equal("renamed", ns.Entries[0].RelativePath);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove, ns, "renamed", null);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_REMOVE_NONEMPTY_REFUSED_FILE_AND_EMPTY_DIRECTORY_REMOVED CATALOG={catalog}");
                        }
                        Assert.Empty(ns.Entries);
                    }
                    Assert.Equal(oldLegacy, await api.DownloadFileAsync(legacyName, "preserved.bin"));
                    if (v7Group)
                    {
                        await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                        if (phase == 2)
                        {
                            v7Oracle[123] ^= 0x39;
                            await ReplaceV7FirstChunkAsync(api, v7Volume, v7FileId!, v7Master, v7Oracle, ct);
                            await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                        }
                        Console.WriteLine($"V8_STANDARD_ORDINARY_V7_GROUP_LIVE PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(v7Oracle))}");
                    }
                    if (OperatingSystem.IsWindows())
                    {
                        await child.StandardInput.WriteLineAsync("CISTANAS_FIXTURE_STOP");
                        await child.StandardInput.FlushAsync(ct);
                    }
                    else
                    {
                        using var signal = Process.Start(new ProcessStartInfo("kill")
                            { ArgumentList = { "-TERM", child.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) }, UseShellExecute = false })!;
                        await signal.WaitForExitAsync(ct); Assert.Equal(0, signal.ExitCode);
                    }
                    await child.WaitForExitAsync(ct); child.WaitForExit();
                    Assert.Equal(0, child.ExitCode);
                    if (OperatingSystem.IsWindows())
                        Assert.Contains(lines, line => line == "V8_STANDARD_WINDOWS_FIXTURE_GRACEFUL_STOP_REQUESTED");
                }
                finally
                {
                    if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
                    if (child.ExitCode != 0 || previous is null) Console.WriteLine(string.Join("\n", lines.TakeLast(30)));
                }
                string pair = Assert.Single(Directory.GetDirectories(backups).Where(p => !before.Contains(p)));
                string copiedLegacy = Path.Combine(pair, V8StandardLocalLegacySnapshot.ObjectsDirectory);
                Assert.True(Directory.Exists(copiedLegacy));
                Assert.NotEmpty(Directory.EnumerateFiles(copiedLegacy, "*", SearchOption.AllDirectories));
                await using (var live = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                {
                    var row = await live.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                    Assert.Null(row.WriterId); Assert.Equal(deployment, row.DeploymentId);
                }
                await using var restored = V8LocalWriterAdmission.Open(pair, readOnly: true);
                var copyStorage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), true);
                if (v7Group)
                {
                    var copiedLegacyStore = new LocalStorageProvider(copiedLegacy, true);
                    Assert.True(await restored.Groups.AsNoTracking().AnyAsync(g => g.GroupName == v7GroupName && g.OwnerUser == owner, ct));
                    var header = Assert.IsType<CistaNAS.Web.Volume.VolumeHeader>(await new VolumeMetadataStore(copiedLegacyStore).LoadAsync(v7Volume, ct));
                    Assert.True(header.RequiresV7GroupTransport && header.UsesChaCha20Chunks);
                    var catalogBytes = Assert.IsType<byte[]>(await copiedLegacyStore.ReadAsync(v7Volume + "/catalog-e2ee.json", ct));
                    var v7Catalog = Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(
                        catalogBytes, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }));
                    var v7Entry = v7Catalog.Files[v7FileId!];
                    Assert.False(v7Entry.UploadPending);
                    Assert.Equal(v7Name, E2eeCrypto.DecryptFilename(v7Entry.EncryptedName, v7Master));
                    await using var restoredV7 = new MemoryStream();
                    byte[]? v7Salt = null, v7Key = null;
                    try
                    {
                        for (int i = 0; i < v7Entry.ChunkCount; i++)
                        {
                            string objectId = v7Entry.ChunkObjectIds.Count > i && !string.IsNullOrEmpty(v7Entry.ChunkObjectIds[i])
                                ? v7Entry.ChunkObjectIds[i] : v7FileId!;
                            byte[] chunk = Assert.IsType<byte[]>(await new S3ChunkStore(copiedLegacyStore).ReadChunkAsync(v7Volume, objectId, i, ct));
                            if (i == 0) { v7Salt = chunk.AsSpan(0, 16).ToArray(); v7Key = E2eeCrypto.DeriveFileKey(v7Master, v7Salt); }
                            byte[] plain = E2eeCrypto.DecryptChunk(chunk, v7Key!, i, v7Salt!,
                                v7Entry.ChunkRevisions.Count > i ? v7Entry.ChunkRevisions[i] : 0, E2eeCrypto.ChunkAlgorithm(true));
                            await restoredV7.WriteAsync(plain, ct); CryptographicOperations.ZeroMemory(plain);
                        }
                        Assert.Equal(v7Oracle, restoredV7.ToArray());
                        Console.WriteLine($"V8_STANDARD_ORDINARY_V7_GROUP_INDEPENDENT PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(restoredV7.ToArray()))}");
                    }
                    finally { if (v7Key is not null) CryptographicOperations.ZeroMemory(v7Key); }
                }
                var verifiedVolume = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                    .ReadVerifiedCreationAsync(deployment, volume, pin, ct));
                using var localKey = V8OwnerPasswordBootstrap.Open(verifiedVolume.Proof.Scope, verifiedVolume.PasswordWrap, password);
                Assert.True(localKey.Borrow().SequenceEqual(group!));
                var restoredReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, copyStorage,
                    new(deployment, volume, 1, catalog), pin, ct);
                Assert.Equal(catalog, restoredReport.CatalogRevision);
                if (namespaceMutations && phase == 3)
                {
                    retainedCiphertextSet = restoredReport.ReferencedCiphertextSetSha256;
                    Assert.NotNull(retainedCiphertextSet);
                    retainedObjects = restoredReport.Objects;
                    Assert.True(retainedObjects > 0);
                }
                if (phase > 3)
                {
                    Assert.Empty(await restored.Set<V8NamespaceNodeRecord>().AsNoTracking().ToArrayAsync(ct));
                    Assert.Single(await restored.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().ToArrayAsync(ct));
                    Assert.Equal(retainedCiphertextSet, restoredReport.ReferencedCiphertextSetSha256);
                    Assert.Equal(retainedObjects, restoredReport.Objects);
                    Assert.Equal(new long?[] { 1, 2, 3 }, await restored.Set<V8SaveOperationReceipt>()
                        .AsNoTracking().Where(r => r.FileId == previous!.File.FileId).OrderBy(r => r.CompletedGeneration)
                        .Select(r => r.CompletedGeneration).ToArrayAsync(ct));
                    Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_TERMINAL_INDEPENDENT_PAIR PHASE={phase} CATALOG={catalog} OBJECTS={retainedObjects} RETAINED_SET_SHA={retainedCiphertextSet} HIDDEN=1");
                    continue;
                }
                // The independently captured pair is opened read-only. The
                // ordinary live descriptor API takes a catalog writer fence,
                // so use the same exact offline validators used by paired
                // recovery rather than mutating a restored database.
                var restoredRow = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == previous!.File.FileId
                    && r.KeyEpoch == 1 && r.Generation == phase, ct);
                var restoredReceipt = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == previous!.File.FileId
                    && r.CompletedGeneration == phase, ct);
                V8AuthenticatedFileReadDescriptor descriptor;
                Func<int, string> key;
                if (phase < 3)
                {
                    var saved = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                        restored, restoredRow, restoredReceipt, previous!, pin, enrollment.Card, ct, allowNamed: true));
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous!, pin,
                        enrollment.Card, saved.OwnerProof, saved.EncryptedMetadata));
                    descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(previous!, metadata, saved.Dek, group!,
                        saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                    key = i => V8SequentialStagingService.ObjectKey(saved.Reservation, i);
                }
                else
                {
                    var saved = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.ValidateCommittedAsync(restored, restoredRow, previous!, pin, ct));
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous!, pin,
                        enrollment.Card, saved.Intent.OwnerProof, saved.Intent.EncryptedMetadata));
                    descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(previous!, metadata, saved.Intent.Dek, group!,
                        saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, o.Revision, o.Sha256)).ToArray());
                    key = i => saved.Objects[i].Key;
                }
                using var restoredReader = V8PinnedFileReader.Open(previous!, descriptor, group!, async (chunk, buffer, token) =>
                {
                    byte[] body = Assert.IsType<byte[]>(await copyStorage.ReadAsync(key(chunk.Ordinal), token));
                    body.AsSpan().CopyTo(buffer.Span);
                    return new(chunk, body.Length);
                }, ct);
                byte[] actual = await HashAsync(restoredReader, ct);
                Assert.Equal(SHA256.HashData(oracle), actual);
                Assert.Equal(Enumerable.Range(1, phase).Select(n => (long?)n), await restored.Set<V8SaveOperationReceipt>()
                    .AsNoTracking().Where(r => r.FileId == previous!.File.FileId).OrderBy(r => r.CompletedGeneration)
                    .Select(r => r.CompletedGeneration).ToArrayAsync(ct));
                Console.WriteLine($"V8_STANDARD_ORDINARY_PROGRAM_INDEPENDENT_SHA GENERATION={phase} BYTES={oracle.Length} FULL_SHA={Convert.ToHexString(actual)}");
            }
            Console.WriteLine(namespaceMutations
                ? "V8_STANDARD_ORDINARY_NAMESPACE_HTTPS_MOVE_RENAME_REMOVE_RESTART_INDEPENDENT_RETAINED_PAIR_LEGACY_FILE_PRESERVED"
                : v7Group ? "V8_STANDARD_ORDINARY_V7_GROUP_AND_V8_SAME_HTTPS_THREE_RESTARTS_INDEPENDENT_BOTH_SHA"
                : "V8_STANDARD_ORDINARY_PROGRAM_HTTPS_LOGIN_THREE_SAVES_THREE_RESTARTS_LEGACY_FILE_RETAINED");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(password);
            if (group is not null) CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(v7Master);
            root.Delete(recursive: true);
        }
    }

    private static async Task<string> WriteV7Async(CistaNasApiClient api, string volume, string name,
        byte[] master, byte[] data, CancellationToken ct)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16), key = E2eeCrypto.DeriveFileKey(master, salt);
        const int chunkSize = 1048576;
        var chunks = new List<byte[]>();
        try
        {
            for (int ordinal = 0; ordinal < E2eeCrypto.ComputeChunkCount(data.Length, chunkSize); ordinal++)
            {
                int offset = ordinal * chunkSize;
                chunks.Add(E2eeCrypto.EncryptChunk(data.AsSpan(offset, Math.Min(chunkSize, data.Length - offset)).ToArray(),
                    key, ordinal, salt, ordinal == 0, algorithm: E2eeCrypto.ChunkAlgorithm(true)));
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        var (id, lease) = await api.CreateFileAsync(volume, E2eeCrypto.EncryptFilename(name, master),
            chunks.Sum(x => (long)x.Length), chunks.Count);
        try
        {
            foreach (var (chunk, index) in chunks.Select((b, i) => (b, i)))
                await api.UploadChunkAsync(volume, id, index, chunk, lease);
            var stage = await api.ListEntriesAsync(volume, ct);
            await api.FinalizeFileAsync(volume, id, chunks.Sum(x => (long)x.Length), lease, chunks.Count, stage.Revision);
            return id;
        }
        finally { await api.ReleaseWriteLeaseAsync(volume, id, lease); }
    }

    private static async Task ReplaceV7FirstChunkAsync(CistaNasApiClient api, string volume, string id,
        byte[] master, byte[] replacement, CancellationToken ct)
    {
        var before = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
        var old = await api.DownloadChunkAsync(volume, id, 0, ct, contentGeneration: before.ContentGeneration);
        byte[] salt = old.Data.AsSpan(0, 16).ToArray(), key = E2eeCrypto.DeriveFileKey(master, salt);
        byte[] changed;
        try { changed = E2eeCrypto.EncryptChunk(replacement.AsSpan(0, 1048576).ToArray(), key, 0, salt, true,
            checked(old.Revision + 1), E2eeCrypto.ChunkAlgorithm(true)); }
        finally { CryptographicOperations.ZeroMemory(key); }
        Assert.Equal(old.Data.Length, changed.Length);
        string lease = await api.AcquireWriteLeaseAsync(volume, id);
        try
        {
            await api.UploadChunkAsync(volume, id, 0, changed, lease, replace: true, revision: old.Revision + 1);
            var stage = await api.ListEntriesAsync(volume, ct);
            await api.FinalizeFileAsync(volume, id, before.EncryptedLength, lease, before.ChunkCount, stage.Revision,
                expectedContentGeneration: before.ContentGeneration);
            var after = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
            Assert.True(after.ContentGeneration > before.ContentGeneration);
        }
        finally { await api.ReleaseWriteLeaseAsync(volume, id, lease); }
    }

    private static async Task VerifyV7Async(CistaNasApiClient api, string volume, string id, string name,
        byte[] master, byte[] expected, CancellationToken ct)
    {
        var entry = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
        Assert.Equal(name, E2eeCrypto.DecryptFilename(entry.EncryptedName, master));
        await using var output = new MemoryStream();
        byte[]? salt = null, key = null;
        try
        {
            for (int i = 0; i < entry.ChunkCount; i++)
            {
                var chunk = await api.DownloadChunkAsync(volume, id, i, ct, contentGeneration: entry.ContentGeneration);
                if (i == 0) { salt = chunk.Data.AsSpan(0, 16).ToArray(); key = E2eeCrypto.DeriveFileKey(master, salt); }
                byte[] plain = E2eeCrypto.DecryptChunk(chunk.Data, key!, i, salt!, chunk.Revision, E2eeCrypto.ChunkAlgorithm(true));
                await output.WriteAsync(plain, ct); CryptographicOperations.ZeroMemory(plain);
            }
            Assert.Equal(expected, output.ToArray());
        }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task<byte[]> HashAsync(V8PinnedFileReader reader, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] bytes = new byte[64 * 1024];
        try
        {
            for (long offset = 0; offset < reader.Length;)
            {
                int count = await reader.ReadAsync(offset, bytes, ct);
                Assert.True(count > 0); hash.AppendData(bytes.AsSpan(0, count)); offset += count;
            }
            return hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
