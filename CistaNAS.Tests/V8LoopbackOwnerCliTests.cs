using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.Themes.Fluent;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.FileSystem.Fuse;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using CistaNAS.Web.Api;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class V8LoopbackOwnerCliTests
{
    [Fact]
    public async Task ChildCliMountsWritesAndRemountsWithoutAWriterInReadOnlyMode()
    {
        string cli = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_CLI_DLL") ?? "";
        string? operatorProgram = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_INDEXED_OPERATOR_DLL");
        bool detailsProof = Environment.GetEnvironmentVariable("CISTANAS_QA_STOPPED_INDEXED_DETAILS") == "1";
        if (operatorProgram is null && cli.Length == 0) return;
        Assert.True(OperatingSystem.IsLinux() && (operatorProgram is not null
            || File.Exists("/dev/fuse") && Path.IsPathFullyQualified(cli) && File.Exists(cli)));
        string? realWeb = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL");
        bool multi = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_MULTI") == "1";
        bool managedBridge = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_PACKAGED_BRIDGE") == "1";
        using var uiDone = new CancellationTokenSource();
        Task? uiReady = null;
        long pairedRevision = 1;
        const string owner = "v8-cli-synthetic-owner", filename = "cli-owned.txt";
        const string accountPassword = "Synthetic-loopback-Account-38!";
        const string volumeSecret = "fixture loopback volume unlock", communicationSecret = "fixture loopback communication pass";
        var root = Directory.CreateTempSubdirectory("qa-v8-cli-");
        string caPem = Path.Combine(root.FullName, "fixture-public-ca.pem");
        using var cert = CreateServerCertificate(caPem);
        string trustDir = root.CreateSubdirectory("isolated-trust").FullName;
        // The desktop UI must preserve the exact folder name chosen by the user.
        string mount = root.CreateSubdirectory(managedBridge ? "mount with space " : "mount").FullName;
        File.SetUnixFileMode(mount, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string path = Path.Combine(mount, filename);
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32),
            phrase = System.Text.Encoding.UTF8.GetBytes(communicationSecret),
            volumePass = System.Text.Encoding.UTF8.GetBytes(volumeSecret);
        byte[] initial = Enumerable.Range(0, 4133).Select(i => (byte)(i * 17 + 3)).ToArray();
        byte[] replacement = Enumerable.Range(0, initial.Length).Select(i => (byte)(i * 29 + 9)).ToArray();
        var extra = new Dictionary<string, byte[]> {
            ["extra.bin"] = Enumerable.Range(0, 61).Select(i => (byte)(9 * i + 8)).ToArray(),
            ["docs/nested/extra.bin"] = Enumerable.Range(0, 8231).Select(i => (byte)(23 * i + 11)).ToArray(),
        };
        string dbPath = Path.Combine(root.FullName, "cli.sqlite");
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var ownerPin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        using var login = new CancellationTokenSource();
        try
        {
            {
                await using var server = BuildHttps(writes: true, createNamed: true);
                await using (var setup = server.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync();
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Assert.True((await users.CreateAsync(new() { Id = owner, UserName = owner }, accountPassword)).Succeeded);
                    var registry = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, owner, enrollment, default));
                }
                await server.StartAsync();
                using var setupHttp = new HttpClient(TrustFixture()) { BaseAddress = Origin(server) };
                using var loginResponse = await setupHttp.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, accountPassword));
                loginResponse.EnsureSuccessStatusCode();
                var loginReply = Assert.IsType<LoginResponse>(await loginResponse.Content.ReadFromJsonAsync<LoginResponse>());
                using var api = new CistaNasV8SigningIdentityClient(Origin(server), loginReply.AccessToken, TrustFixture());
                var ownerScope = api.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await api.GetOwnAsync()), deployment, ownerPin);
                Assert.Equal(V8OwnerVolumeCreation.Created, await api.CreateOwnerVolumeAsync(ownerScope,
                    api.PrepareOwnerVolume(ownerScope, volume, volumePass)));
                var state = Assert.IsType<V8OwnOwnerVolume>(await api.ReadOwnOwnerVolumeAsync(ownerScope, volume));
                using var input = new MemoryStream(initial, writable: false);
                var draft = await api.PrepareNamedOwnerRootFileAsync(ownerScope, state, filename, input, input.Length,
                    volumePass, phrase, login.Token, chunkSize: 4096);
                await api.BeginOwnerFileSaveAsync(ownerScope, draft, login.Token);
                for (int ordinal = 0; ordinal < draft.ChunkCount; ordinal++)
                    await api.StageOwnerFileChunkAsync(ownerScope, draft, ordinal, login.Token);
                Assert.Equal(1, (await api.CommitOwnerFileSaveAsync(ownerScope, draft, login.Token)).Generation);

                if (multi)
                {
                    using var group = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                    Guid docs = Guid.NewGuid(), nested = Guid.NewGuid();
                    byte[] groupBytes = group.Borrow().ToArray();
                    try
                    {
                    Console.WriteLine("V8_MULTI_SEED_ROOT_MKDIR begin");
                    Assert.True(await api.CreateVerifiedOwnerRootDirectoryAsync(ownerScope,
                        V8NamespaceRecords.Seal("docs", groupBytes, new(deployment, volume, docs, null, null, 1, 1, 0, docs),
                            ownerPin, phrase, enrollment.Salt, 1), login.Token));
                    Console.WriteLine("V8_MULTI_SEED_ROOT_MKDIR completed; child mkdir begin");
                    Assert.True(await api.CreateVerifiedOwnerRootChildDirectoryAsync(ownerScope,
                        V8NamespaceRecords.Seal("nested", groupBytes, new(deployment, volume, nested, docs, null, 1, 1, 0, nested),
                            ownerPin, phrase, enrollment.Salt, 1), login.Token));
                    Console.WriteLine("V8_MULTI_SEED_CHILD_MKDIR completed; file saves begin");
                    using var top = new MemoryStream(extra["extra.bin"], false);
                    await SaveAsync(await api.PrepareNamedOwnerRootFileAsync(ownerScope, state, "extra.bin", top, top.Length,
                        volumePass, phrase, login.Token, chunkSize: 4096));
                    using var deep = new MemoryStream(extra["docs/nested/extra.bin"], false);
                    await SaveAsync(await api.PrepareNamedOwnerChildFileAsync(ownerScope, state,
                        new(deployment, volume, Guid.NewGuid(), 1), Guid.NewGuid(), nested, "extra.bin", deep, deep.Length,
                        volumePass, phrase, login.Token, chunkSize: 4096, deeper: true));
                    var catalog = Assert.IsType<V8VerifiedNamespace>(await api.ListVerifiedOwnerNamespaceAsync(
                        ownerScope, enrollment.Card, volume, 1, groupBytes, login.Token));
                    pairedRevision = catalog.CatalogRevision;
                    Assert.Equal(5, catalog.Entries.Count);
                    Console.WriteLine("V8_MULTI_SEED_CATALOG completed; 5 entries");
                    }
                    finally { CryptographicOperations.ZeroMemory(groupBytes); }
                    async Task SaveAsync(CistaNasV8SigningIdentityClient.OwnerFileSaveDraft item)
                    {
                        await api.BeginOwnerFileSaveAsync(ownerScope, item, login.Token);
                        for (int index = 0; index < item.ChunkCount; index++)
                            await api.StageOwnerFileChunkAsync(ownerScope, item, index, login.Token);
                        Assert.Equal(1, (await api.CommitOwnerFileSaveAsync(ownerScope, item, login.Token)).Generation);
                    }
                }
                if (realWeb is null && operatorProgram is null)
                {
                await RunChildMountAsync(Origin(server), writable: true, async (child, deadline) =>
                {
                    await using (var old = File.OpenRead(path))
                        Assert.Equal(SHA256.HashData(initial), await SHA256.HashDataAsync(old, deadline));
                    var dirty = Task.Run(async () =>
                    {
                        int fd, errno;
                        for (int attempt = 0; ; attempt++)
                        {
                            deadline.ThrowIfCancellationRequested();
                            fd = OpenExistingReadWrite(path, 2); // Linux O_RDWR, existing file only.
                            if (fd >= 0) break;
                            errno = Marshal.GetLastPInvokeError();
                            if (errno != 16 || attempt >= 19)
                                throw new IOException($"CLI writable kernel open failed with errno {errno}.");
                            // Read release notifications may trail the preceding syscall.
                            await Task.Delay(25, deadline);
                        }
                        using var file = new SafeFileHandle((IntPtr)fd, ownsHandle: true);
                        Console.WriteLine("V8_CLI_KERNEL_WRITE_HANDLE_OPEN");
                        RandomAccess.Write(file, replacement, 0);
                        Console.WriteLine("V8_CLI_KERNEL_WRITE_BUFFERED");
                        if (FlushExistingHandle(file) != 0)
                            throw new IOException($"CLI kernel fsync failed with errno {Marshal.GetLastPInvokeError()}.");
                    }, deadline);
                    await RequireSavePromptAsync(child, "V8 volume password: ", volumeSecret, dirty, deadline);
                    await RequireSavePromptAsync(child, "V8 communication password: ", communicationSecret, dirty, deadline);
                    await dirty.WaitAsync(deadline);
                    Console.WriteLine("V8_CLI_CHILD_KERNEL_WRITE_FSYNC");
                });

                using var group = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] key = group.Borrow().ToArray();
                try
                {
                    var names = Assert.IsType<V8VerifiedNamespace>(await api.ListVerifiedOwnerNamespaceAsync(
                        ownerScope, enrollment.Card, volume, 1, key, login.Token));
                    Assert.Equal(2, Assert.Single(names.Entries).FileScope!.ContentGeneration);
                }
                finally { CryptographicOperations.ZeroMemory(key); }
                }
                await server.StopAsync();
            }
            if (operatorProgram is not null)
            {
                await RunIndexedOperatorCommandAsync(operatorProgram);
                return;
            }
            if (realWeb is not null)
            {
                await RunActualProgramPairAsync(realWeb);
                return;
            }
            {
                await using var server = BuildHttps(writes: false); // No writable route on remount.
                await server.StartAsync();
                await RunChildMountAsync(Origin(server), writable: false, async (_, deadline) =>
                {
                    await using var file = File.OpenRead(path);
                    Assert.Equal(replacement.Length, file.Length);
                    byte[] actual = await SHA256.HashDataAsync(file, deadline);
                    Assert.Equal(SHA256.HashData(replacement), actual);
                    var exception = Record.Exception(() => { using var unwritable = File.OpenHandle(
                        path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); });
                    Assert.True(exception is UnauthorizedAccessException or IOException);
                    Console.WriteLine($"V8_CLI_CHILD_KERNEL_READONLY_REMOUNT_SHA {Convert.ToHexString(actual)}");
                });
                await server.StopAsync();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(volumePass);
            uiDone.Cancel();
            if (await MountToolAsync("mountpoint", "-q", mount) != 0) root.Delete(recursive: true);
        }

        async Task RunIndexedOperatorCommandAsync(string actualWebDll)
        {
            // Only ordinary admission/staging. Gracefully close before asking for commit.
            // No process kill, clock manipulation, storage/provider fault, or terminal mutation.
            var expected = new V8ExpectedSnapshot(deployment, volume, 1, 1);
            File.SetUnixFileMode(root.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string before = Path.Combine(root.FullName, "independent-prior");
            string detachedSeed = Path.Combine(root.FullName, "detached-seed");
            var report = await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"),
                detachedSeed, expected, ownerPin);
            Assert.Equal(1, report.Files);
            // Build the independently normalized archive before publishing its path.
            // Only that fresh staged output gets journal-mode normalization.
            string archiveStage = Path.Combine(root.FullName, "independent-prior-unpublished");
            Directory.CreateDirectory(archiveStage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string candidate = Path.Combine(archiveStage, V8QuiescedLocalPair.DatabaseFile);
            using (var seed = Connection(Path.Combine(detachedSeed, V8QuiescedLocalPair.DatabaseFile), SqliteOpenMode.ReadOnly))
            using (var export = Connection(candidate, SqliteOpenMode.ReadWriteCreate))
            {
                seed.Open();
                export.Open();
                seed.BackupDatabase(export);
                using var cmd = export.CreateCommand();
                cmd.CommandText = "PRAGMA journal_mode=DELETE";
                Assert.Equal("delete", Assert.IsType<string>(cmd.ExecuteScalar()), ignoreCase: true);
            }
            var archiveOptions = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                new SqliteConnectionStringBuilder { DataSource = candidate, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()).Options;
            await using (var archived = new AppDbContext(archiveOptions))
            {
                var archiveObjects = new LocalStorageProvider(Path.Combine(archiveStage, V8QuiescedLocalPair.ObjectsDirectory),
                    enableImmutableCreate: true);
                Assert.Equal(report, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(archived,
                    new LocalStorageProvider(Path.Combine(detachedSeed, V8QuiescedLocalPair.ObjectsDirectory)),
                    archiveObjects, expected, ownerPin, default));
                Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(archived, archiveObjects, expected, ownerPin));
            }
            Directory.Move(archiveStage, before);
            string beforeDb = Path.Combine(before, V8QuiescedLocalPair.DatabaseFile);
            var originalArchive = Inventory(before);
            Assert.DoesNotContain(originalArchive, x => x.Contains(".sqlite-wal:") || x.Contains(".sqlite-shm:")
                || x.Contains(".sqlite-journal:"));
            Console.WriteLine("V8_STOPPED_INDEXED_NORMALIZED_ARCHIVE_PUBLISHED");
            byte[] priorDatabase = SHA256.HashData(await File.ReadAllBytesAsync(beforeDb));
            string work = Path.Combine(root.FullName, "serve-pair");
            await V8QuiescedLocalPair.CopyDedicatedWorkAsync(beforeDb,
                Path.Combine(before, V8QuiescedLocalPair.ObjectsDirectory), work, expected, ownerPin);
            dbPath = Path.Combine(work, V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            // This is the fixture's freshly prepared mutable work role, before
            // normal writes and stop. Its journal mode is never changed by inspection.
            using (var initializeWork = Connection(dbPath, SqliteOpenMode.ReadWrite))
            {
                initializeWork.Open();
                using var cmd = initializeWork.CreateCommand();
                cmd.CommandText = "PRAGMA journal_mode=WAL";
                Assert.Equal("wal", Assert.IsType<string>(cmd.ExecuteScalar()), ignoreCase: true);
            }
            string leasePath = Path.Combine(root.FullName, "serve-pair.lock");
            Guid saveId = Guid.NewGuid();
            Guid fileId;
            using var selectLifetime = new CancellationTokenSource();
            {
                await using var role = new FileStream(leasePath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                await using var writing = BuildHttps(writes: true);
                await writing.StartAsync();
                var busy = await InspectViaProgramAsync(Path.Combine(root.FullName, "lease-held-refusal"), drained: true);
                Assert.Equal(3, busy.Exit);
                Assert.Empty(busy.Out);
                Assert.Equal("LeaseBusyOrUnavailable", busy.Error);
                Assert.False(Directory.Exists(Path.Combine(root.FullName, "lease-held-refusal")));
                Console.WriteLine("V8_STOPPED_INDEXED_STATUS_HELD_LEASE_REFUSED");
                using var http = new HttpClient(TrustFixture()) { BaseAddress = Origin(writing) };
                using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, accountPassword));
                response.EnsureSuccessStatusCode();
                var token = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
                using var client = new CistaNasV8SigningIdentityClient(Origin(writing), token.AccessToken, TrustFixture());
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                using var group = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] key = group.Borrow().ToArray();
                try
                {
                    var catalog = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        scope, enrollment.Card, volume, 1, key, selectLifetime.Token));
                    var prior = Assert.Single(catalog.Entries).FileScope!;
                    Assert.Equal(1, prior.ContentGeneration);
                    fileId = prior.File.FileId;
                    using var appInput = new MemoryStream(replacement, writable: false);
                    var draft = await client.PrepareOwnerFileFromStreamAsync(scope, state, prior.File, saveId,
                        prior.ContentGeneration, appInput, appInput.Length, volumePass, selectLifetime.Token, chunkSize: 4096);
                    draft = client.SignPreparedOwnerFileSave(scope, draft, phrase, selectLifetime.Token);
                    Assert.Equal(2, draft.ChunkCount);
                    await client.BeginOwnerFileSaveAsync(scope, draft, selectLifetime.Token);
                    await client.StageOwnerFileChunkAsync(scope, draft, 0, selectLifetime.Token);
                    if (detailsProof)
                    {
                        await client.StageOwnerFileChunkAsync(scope, draft, 1, selectLifetime.Token);
                        Assert.Equal(2, (await client.CommitOwnerFileSaveAsync(scope, draft, selectLifetime.Token)).Generation);
                        using var latestInput = new MemoryStream(initial.AsSpan(0, 112).ToArray(), writable: false);
                        var latest = await client.PrepareOwnerFileFromStreamAsync(scope, state, prior.File, Guid.NewGuid(),
                            2, latestInput, latestInput.Length, volumePass, selectLifetime.Token, chunkSize: 4096);
                        latest = client.SignPreparedOwnerFileSave(scope, latest, phrase, selectLifetime.Token);
                        await client.BeginOwnerFileSaveAsync(scope, latest, selectLifetime.Token);
                        await client.StageOwnerFileChunkAsync(scope, latest, 0, selectLifetime.Token);
                        Assert.Equal(3, (await client.CommitOwnerFileSaveAsync(scope, latest, selectLifetime.Token)).Generation);
                        var now = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                            scope, enrollment.Card, volume, 1, key, selectLifetime.Token));
                        Assert.Equal(3, now.CatalogRevision);
                        Assert.Equal(new V8PinnedReadScope(prior.File, 3), Assert.Single(now.Entries).FileScope);
                        pairedRevision = 3;
                    }
                }
                finally { CryptographicOperations.ZeroMemory(key); }
                await writing.StopAsync();
                Console.WriteLine("V8_INDEXED_ORDINARY_STAGE_THEN_GRACEFUL_STOP");
            }

            byte[] workingDatabase = SHA256.HashData(await File.ReadAllBytesAsync(dbPath));
            string originalWorkDb = dbPath;
            static byte[]? WalDigest(string db) => File.Exists(db + "-wal")
                ? SHA256.HashData(File.ReadAllBytes(db + "-wal")) : null;
            var priorWal = WalDigest(beforeDb);
            var workWal = WalDigest(originalWorkDb);
            bool priorShm = File.Exists(beforeDb + "-shm"), workShm = File.Exists(originalWorkDb + "-shm");
            string exports = Path.Combine(root.FullName, "independent-status-exports");
            string unconfirmedPath = Path.Combine(root.FullName, "require-confirmation");
            var unconfirmed = await InspectViaProgramAsync(unconfirmedPath, drained: false);
            Assert.Equal(3, unconfirmed.Exit);
            Assert.Empty(unconfirmed.Out);
            Assert.Equal("OperatorNotStoppedAndDrained", unconfirmed.Error);
            Assert.False(Directory.Exists(unconfirmedPath));
            var inspected = await InspectViaProgramAsync(exports, drained: true);
            Assert.Equal(0, inspected.Exit);
            Assert.Empty(inspected.Error);
            using (var counts = JsonDocument.Parse(inspected.Out))
            {
                Assert.Equal(4, counts.RootElement.EnumerateObject().Count());
                Assert.Equal(detailsProof ? 0 : 1, counts.RootElement.GetProperty("active").GetInt32());
                Assert.Equal(0, counts.RootElement.GetProperty("deadlineElapsed").GetInt32());
                Assert.Equal(0, counts.RootElement.GetProperty("expired").GetInt32());
                Assert.Equal(detailsProof ? 3 : 1, counts.RootElement.GetProperty("completed").GetInt32());
            }
            if (detailsProof)
            {
                var detailed = await InspectViaProgramAsync(Path.Combine(root.FullName, "independent-detail-exports"),
                    drained: true, details: true);
                Assert.Equal(0, detailed.Exit);
                Assert.Empty(detailed.Error);
                using var inventory = JsonDocument.Parse(detailed.Out);
                var body = inventory.RootElement;
                Assert.Equal(3, body.EnumerateObject().Count());
                Assert.Equal(3, body.GetProperty("workingCatalogRevision").GetInt64());
                var archived = body.GetProperty("priorArchive");
                Assert.Equal(2, archived.EnumerateObject().Count());
                Assert.True(archived.GetProperty("verified").GetBoolean());
                Assert.Equal(1, archived.GetProperty("catalogRevision").GetInt64());
                var rows = body.GetProperty("operations").EnumerateArray().OrderBy(x =>
                    x.GetProperty("completedGeneration").GetInt64()).ToArray();
                Assert.Equal(3, rows.Length);
                for (int i = 0; i < rows.Length; i++)
                {
                    var entry = rows[i];
                    Assert.Equal(9, entry.EnumerateObject().Count());
                    Assert.Equal(fileId, entry.GetProperty("fileId").GetGuid());
                    Assert.Equal(i, entry.GetProperty("expectedGeneration").GetInt64());
                    Assert.Equal(i + 1, entry.GetProperty("completedGeneration").GetInt64());
                    Assert.Equal(3, entry.GetProperty("currentDescriptorGeneration").GetInt64());
                    Assert.Equal("Completed", entry.GetProperty("state").GetString());
                    Assert.False(entry.GetProperty("tombstoned").GetBoolean());
                    Assert.Equal(entry.GetProperty("totalOrdinals").GetInt32(), entry.GetProperty("boundOrdinals").GetInt32());
                }
                Assert.Equal(saveId, rows[1].GetProperty("saveId").GetGuid());
                Console.WriteLine("V8_INDEXED_DETAILS_PRIOR1_CURRENT3_COMPLETED1_2_3_NO_PENDING");
            }
            else Console.WriteLine("V8_INDEXED_OPERATOR_COMMAND_COUNTS_ONLY_ACTIVE1_COMPLETED1");
            Assert.Equal(workingDatabase, SHA256.HashData(await File.ReadAllBytesAsync(originalWorkDb)));
            Assert.Equal(priorDatabase, SHA256.HashData(await File.ReadAllBytesAsync(beforeDb)));
            Assert.Equal(priorWal, WalDigest(beforeDb));
            Assert.Equal(originalArchive, Inventory(before));
            bool newEmptyWal = workWal is null && File.Exists(originalWorkDb + "-wal");
            if (workWal is not null) Assert.Equal(workWal, WalDigest(originalWorkDb));
            else if (newEmptyWal) Assert.Equal(0L, new FileInfo(originalWorkDb + "-wal").Length);
            Assert.False(File.Exists(originalWorkDb + "-journal"));
            Console.WriteLine($"V8_STOPPED_INDEXED_ARCHIVE_AND_WORK_CONTENT_UNCHANGED priorShm={priorShm}/{File.Exists(beforeDb + "-shm")} workShm={workShm}/{File.Exists(originalWorkDb + "-shm")} workNewEmptyWal={newEmptyWal}");
            Console.WriteLine($"V8_STOPPED_INDEXED_WORK_DB_SHA {Convert.ToHexString(workingDatabase)}");
            Console.WriteLine($"V8_STOPPED_INDEXED_WORK_PREEXISTING_WAL_SHA {(workWal is null ? "absent" : Convert.ToHexString(workWal))}");
            if (!detailsProof) Console.WriteLine("V8_STOPPED_INDEXED_EXPORTED_STATUS_ACTIVE_PARTIAL_AND_COMPLETED");

            // Reopen the independently copied and verified prior export for the old full
            // plaintext. This does not touch the original DB or object store.
            dbPath = Path.Combine(exports, "prior", V8QuiescedLocalPair.DatabaseFile);
            storage = new LocalStorageProvider(Path.Combine(exports, "prior", V8QuiescedLocalPair.ObjectsDirectory),
                enableImmutableCreate: true);
            await using (var reopened = BuildHttps(writes: false))
            {
                await reopened.StartAsync();
                using var http = new HttpClient(TrustFixture()) { BaseAddress = Origin(reopened) };
                using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, accountPassword));
                response.EnsureSuccessStatusCode();
                var auth = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
                using var client = new CistaNasV8SigningIdentityClient(Origin(reopened), auth.AccessToken, TrustFixture());
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                using var group = V8OwnerPasswordBootstrap.Open(vol.Scope, vol.PasswordWrap, volumePass);
                byte[] key = group.Borrow().ToArray(), plaintext = new byte[initial.Length];
                try
                {
                    var catalog = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        scope, enrollment.Card, volume, 1, key, login.Token));
                    var file = Assert.Single(catalog.Entries);
                    Assert.Equal(1, file.FileScope!.ContentGeneration);
                    using var pinned = await client.OpenVerifiedOwnerPinnedFileAsync(scope, file.FileScope,
                        file.VerifiedMetadata!, key, login.Token);
                    Assert.Equal(initial.LongLength, pinned.Length);
                    Assert.Equal(initial.Length, await pinned.ReadAsync(0, plaintext, login.Token));
                    byte[] actual = SHA256.HashData(plaintext);
                    Assert.Equal(SHA256.HashData(initial), actual);
                    Console.WriteLine($"V8_STOPPED_INDEXED_EXPORTED_PRIOR_PLAINTEXT_SHA {plaintext.Length} {Convert.ToHexString(actual)}");
                }
                finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(plaintext); }
                await reopened.StopAsync();
            }
            Assert.Equal(workingDatabase, SHA256.HashData(await File.ReadAllBytesAsync(originalWorkDb)));
            Assert.Equal(priorDatabase, SHA256.HashData(await File.ReadAllBytesAsync(beforeDb)));
            Assert.Equal(priorWal, WalDigest(beforeDb));
            Assert.Equal(originalArchive, Inventory(before));
            if (workWal is not null) Assert.Equal(workWal, WalDigest(originalWorkDb));
            else if (File.Exists(originalWorkDb + "-wal")) Assert.Equal(0L, new FileInfo(originalWorkDb + "-wal").Length);

            async Task<(int Exit, string Out, string Error)> InspectViaProgramAsync(string export, bool drained, bool details = false)
            {
                Assert.True(Path.IsPathFullyQualified(actualWebDll) && File.Exists(actualWebDll));
                var command = new ProcessStartInfo("dotnet")
                {
                    WorkingDirectory = root.FullName,
                    RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
                };
                foreach (var value in new[]
                {
                    actualWebDll, "--v8-inspect-stopped-indexed",
                    "--workspace", root.FullName, "--archived-prior", before, "--fresh-export", export,
                    "--deployment", deployment.ToString("D"), "--volume", volume.ToString("D"),
                    "--epoch", "1", "--current-revision", pairedRevision.ToString(System.Globalization.CultureInfo.InvariantCulture), "--prior-revision", "1",
                    "--owner-id", owner, "--owner-fingerprint", ownerPin.Fingerprint,
                }) command.ArgumentList.Add(value);
                if (drained) command.ArgumentList.Add("--confirm-stopped-and-drained");
                if (details) command.ArgumentList.Add("--details");
                command.Environment.Remove("CistaNas__Jwt__SigningKey");
                command.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
                using var child = Process.Start(command)!;
                var output = child.StandardOutput.ReadToEndAsync();
                var error = child.StandardError.ReadToEndAsync();
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                try { await child.WaitForExitAsync(deadline.Token); }
                finally
                {
                    if (!child.HasExited)
                    {
                        await MountToolAsync("kill", "-TERM", child.Id.ToString());
                        await child.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
                    }
                }
                return (child.ExitCode, (await output).Trim(), (await error).Trim());
            }

            static SqliteConnection Connection(string path, SqliteOpenMode mode)
                => new(new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString());
            static string[] Inventory(string pair)
                => Directory.EnumerateFiles(pair, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal)
                    .Select(f => Path.GetRelativePath(pair, f) + ":" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f))))
                    .ToArray();
        }

        async Task RunActualProgramPairAsync(string web)
        {
            Assert.True(Path.IsPathFullyQualified(web) && File.Exists(web));
            File.SetUnixFileMode(root.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string source = Path.Combine(root.FullName, "source-pair");
            string work = Path.Combine(root.FullName, "serve-pair");
            bool named = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_NAMED_LOOPBACK") == "1";
            string namedCa = Path.Combine(root.FullName, "named-test-ca.pem");
            string? managedPfx = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PACKAGED_TLS_PFX");
            using var namedCert = named
                ? managedBridge
                    ? X509CertificateLoader.LoadPkcs12FromFile(
                        managedPfx ?? throw new InvalidOperationException("Fixture certificate absent."), "",
                        X509KeyStorageFlags.EphemeralKeySet)
                    : CreateServerCertificate(namedCa, namedOnly: true)
                : null;
            string certPath = Path.Combine(root.FullName, "tls.pfx");
            await File.WriteAllBytesAsync(certPath, (namedCert ?? cert).Export(X509ContentType.Pfx));
            File.SetUnixFileMode(certPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var expected = new V8ExpectedSnapshot(deployment, volume, 1, pairedRevision);
            var report = await V8QuiescedLocalPair.CopyAsync(dbPath, Path.Combine(root.FullName, "objects"), source, expected, ownerPin);
            Assert.Equal(multi ? 3 : 1, report.Files);
            var preserved = SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(source, "database.sqlite")));
            Assert.False(Directory.Exists(work));
            Assert.False(File.Exists(Path.Combine(source, V8QuiescedLocalPair.DedicatedWorkMarker)));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyDedicatedWorkAsync(
                Path.Combine(source, V8QuiescedLocalPair.DatabaseFile), Path.Combine(source, V8QuiescedLocalPair.ObjectsDirectory),
                work, expected with { CatalogRevision = pairedRevision + 1 }, ownerPin));
            Assert.False(Directory.Exists(work));
            Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pair-tmp-*"));
            Console.WriteLine("V8_REAL_PROGRAM_REJECTED_PAIR_NOT_PUBLISHED");

            for (int iteration = 0; iteration < 2; ++iteration)
            {
                int port = FreeLoopbackPort();
                var endpoint = new Uri($"https://{(named ? "localhost" : "127.0.0.1")}:{port}");
                var (proc, output) = LaunchWeb(port, paired: true);
                using (proc)
                try
                {
                    await WaitForProgramAsync(proc, output, endpoint, paired: true);
                    Assert.Equal("verified working pair", await File.ReadAllTextAsync(Path.Combine(work,
                        V8QuiescedLocalPair.DedicatedWorkMarker)));
                    Assert.False(File.Exists(Path.Combine(source, V8QuiescedLocalPair.DedicatedWorkMarker)));
                    Console.WriteLine($"V8_REAL_PROGRAM_PUBLISHED_WORK_ROLE {iteration}");
                    if (named && iteration == 0)
                    {
                        using var numeric = new HttpClient(TrustFixture(namedCert))
                            { BaseAddress = new Uri($"https://127.0.0.1:{port}") };
                        var failure = await Assert.ThrowsAsync<HttpRequestException>(() =>
                            numeric.GetAsync("/api/v8/owner/volumes"));
                        Assert.Equal(HttpRequestError.SecureConnectionError, failure.HttpRequestError);
                        Console.WriteLine("V8_REAL_PROGRAM_DNS_ONLY_SAN_REFUSED_NUMERIC_TLS");
                    }
                    using var http = new HttpClient(TrustFixture(namedCert)) { BaseAddress = endpoint };
                    using var loginResult = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, accountPassword));
                    Console.WriteLine($"V8_REAL_PROGRAM_ORDINARY_LOGIN_HTTP {(int)loginResult.StatusCode}");
                    loginResult.EnsureSuccessStatusCode();
                    var auth = Assert.IsType<LoginResponse>(await loginResult.Content.ReadFromJsonAsync<LoginResponse>());
                    http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);
                    using var options = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head,
                        "/api/v8/owner/volumes/signed-file-save-capability"));
                    Assert.True(options.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                    Assert.False(options.Headers.Contains("X-CistaNAS-V8-Owner-Save-Capability"));
                    using var ordinaryPut = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}", new { });
                    Assert.Equal(HttpStatusCode.MethodNotAllowed, ordinaryPut.StatusCode);

                    if (iteration == 0)
                    {
                        var (parallel, parallelLog) = LaunchWeb(FreeLoopbackPort(), paired: true);
                        using (parallel)
                        {
                            await parallel.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(20)).Token);
                            Assert.NotEqual(0, parallel.ExitCode);
                            Assert.Contains("serve-pair.lock", await parallelLog);
                        }
                    }
                    Func<CancellationToken, Task> mountedTest = async stop =>
                    {
                        await using var file = File.OpenRead(path);
                        byte[] hash = await SHA256.HashDataAsync(file, stop);
                        Assert.Equal(initial.LongLength, file.Length);
                        Assert.Equal(SHA256.HashData(initial), hash);
                        if (named)
                        {
                            var writeError = Record.Exception(() =>
                            {
                                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                            });
                            Assert.True(writeError is UnauthorizedAccessException or IOException);
                            Console.WriteLine($"V8_REAL_PROGRAM_HOSTNAME_WRITE_OPEN_REFUSED {iteration}");
                        }
                        Console.WriteLine($"V8_REAL_PROGRAM_KERNEL_PAIR_SHA {iteration} {Convert.ToHexString(hash)}");
                        if (multi)
                        {
                            CheckListing(mount, "cli-owned.txt", "docs", "extra.bin");
                            CheckListing(Path.Combine(mount, "docs"), "nested");
                            CheckListing(Path.Combine(mount, "docs", "nested"), "extra.bin");
                            await using var rootPeer = File.OpenRead(Path.Combine(mount, "extra.bin"));
                            await using var deepPeer = File.OpenRead(Path.Combine(mount, "docs/nested/extra.bin"));
                            foreach (var (relative, bytes) in extra)
                            {
                                var more = relative.Contains('/') ? deepPeer : rootPeer;
                                Assert.Equal(bytes.LongLength, more.Length);
                                byte[] actual = await SHA256.HashDataAsync(more, stop);
                                Assert.Equal(SHA256.HashData(bytes), actual);
                                Console.WriteLine($"V8_NATIVE_MULTI_SHA {iteration} {relative} {bytes.Length} {Convert.ToHexString(actual)}");
                            }
                            await rootPeer.DisposeAsync();
                            await using var reopened = File.OpenRead(Path.Combine(mount, "extra.bin"));
                            Assert.Equal(SHA256.HashData(extra["extra.bin"]), await SHA256.HashDataAsync(reopened, stop));
                            Console.WriteLine($"V8_NATIVE_MULTI_REOPEN {iteration}");
                        }
                        static void CheckListing(string directory, params string[] names) =>
                            Assert.Equal(names, Directory.EnumerateFileSystemEntries(directory)
                                .Select(p => Path.GetFileName(p)).OrderBy(x => x, StringComparer.Ordinal).ToArray());
                    };
                    if (managedBridge)
                        await RunManagedAsync(endpoint, namedCert, auth.AccessToken, iteration, mountedTest);
                    else
                        await RunChildMountAsync(endpoint, writable: false, (_, stop) => mountedTest(stop), named ? namedCa : null);
                }
                finally
                {
                    await StopProgramAsync(proc);
                    Console.WriteLine("V8_REAL_PROGRAM_CHILD_STARTUP_DIAGNOSTICS:");
                    Console.WriteLine(await output);
                }
            }
            Assert.Equal(preserved, SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(source, "database.sqlite"))));

            var (stock, stockLog) = LaunchWeb(FreeLoopbackPort(), paired: false);
            using (stock)
            {
                // Legacy startup pointed at a dedicated working pair must refuse before services touch it.
                try
                {
                    await stock.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(20)).Token);
                    Assert.NotEqual(0, stock.ExitCode);
                    Assert.Contains("Use the dedicated read-only Program profile", await stockLog);
                    Console.WriteLine("V8_REAL_PROGRAM_LEGACY_REFUSED_PAIRED_WORK_ROOT");
                }
                finally { await StopProgramAsync(stock); }
            }

            async Task RunManagedAsync(Uri endpoint, X509Certificate2? expectedCertificate, string token,
                int iteration, Func<CancellationToken, Task> use)
            {
                Assert.True(named && expectedCertificate is not null);
                using var mountedLogin = new CancellationTokenSource();
                async Task BoundaryChecksAsync()
                {
                    using var before = new CancellationTokenSource();
                    before.Cancel();
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                        V8LinuxPackagedReadOnlySession.RunAsync(mount, endpoint, token, deployment, volume, ownerPin,
                            _ => throw new InvalidOperationException("Pre-cancel cannot prompt."),
                            mountedLogin.Token, _ => throw new InvalidOperationException("Pre-cancel cannot mount."), before.Token));
                    Assert.Equal(32, await MountToolAsync("mountpoint", "-q", mount));
                    Console.WriteLine("V8_PACKAGED_PRE_ATTACH_CANCEL_CLEAN");
                    using var edge = new CancellationTokenSource();
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                        V8LinuxPackagedReadOnlySession.RunAsync(mount, endpoint, token, deployment, volume, ownerPin,
                            _ => ValueTask.FromResult(volumePass.ToArray()), mountedLogin.Token,
                            _ => throw new InvalidOperationException("Attach-boundary cancellation cannot enter application use."),
                            edge.Token, attachedObservation: edge.Cancel));
                    Assert.Equal(32, await MountToolAsync("mountpoint", "-q", mount));
                    Console.WriteLine("V8_PACKAGED_ATTACH_BOUNDARY_CANCEL_CLEAN");
                }
                if (iteration == 0) await BoundaryChecksAsync();
                using var local = new CistaNasV8SigningIdentityClient(endpoint, token,
                    V8LoopbackOwnerFuseMount.CreateLoopbackHostnameHandler(endpoint));
                var state = Assert.IsType<V8OwnSigningIdentity>(await local.GetOwnAsync(mountedLogin.Token));
                var helper = Assert.IsType<DesktopV8LinuxMount>(DesktopV8LinuxMount.TryBind(endpoint, token, mountedLogin.Token));
                uiReady ??= StartDesktopAsync(uiDone.Token);
                await uiReady.WaitAsync(TimeSpan.FromSeconds(12));
                var window = await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    var view = new V8OwnerVolumesWindow(new(local, state, mountedLogin.Token, helper));
                    view.Show();
                    view.FindControl<TextBox>("Deployment")!.Text = deployment.ToString("D");
                    view.FindControl<TextBox>("Fingerprint")!.Text = ownerPin.Fingerprint;
                    Click(view, "Verify");
                    return view;
                });
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(24));
                try
                {
                    await WaitForUiAsync(() => window.FindControl<ListBox>("VolumeIds")!.ItemsSource?
                        .Cast<object>().Contains(volume) == true, deadline.Token);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        var pass = window.FindControl<TextBox>("LinuxMountPassword")!;
                        Assert.Equal('*', pass.PasswordChar);
                        window.FindControl<ListBox>("VolumeIds")!.SelectedItem = volume;
                        window.FindControl<TextBox>("LinuxMountFolder")!.Text = mount;
                        pass.Text = volumeSecret;
                        Click(window, "MountLinux");
                        Assert.True(string.IsNullOrEmpty(pass.Text));
                    });
                    await WaitForUiAsync(() => window.FindControl<TextBlock>("Status")!.Text == "読み取り専用でマウントしました。",
                        deadline.Token);
                    Assert.Equal(0, await MountToolAsync("mountpoint", "-q", mount));
                    // Ordinary owner-list refresh must not hide or change the actual mounted volume.
                    var expectedMountStatus = $"読み取り専用: {mount}\nボリューム: {volume:D}";
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        Assert.Equal(expectedMountStatus, window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text);
                        Assert.False(window.FindControl<Button>("PickLinuxMountFolder")!.IsEffectivelyEnabled);
                        Click(window, "Refresh");
                    });
                    await WaitForUiAsync(() => window.FindControl<StackPanel>("Panel")!.IsEnabled, deadline.Token);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        Assert.Equal(expectedMountStatus, window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text);
                        Assert.False(window.FindControl<Button>("PickLinuxMountFolder")!.IsEffectivelyEnabled);
                        Assert.True(window.FindControl<Button>("UnmountLinux")!.IsEffectivelyEnabled);
                    });
                    Assert.Equal(0, await MountToolAsync("mountpoint", "-q", mount));
                    Console.WriteLine($"V8_LINUX_UI_NATIVE_READY {iteration}");
                    await use(deadline.Token).WaitAsync(deadline.Token);
                    if (iteration == 0)
                    {
                        await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountLinux"));
                        await WaitForUiAsync(() => window.FindControl<TextBlock>("Status")!.Text == "読み取り専用マウントを解除しました。",
                            deadline.Token);
                        await WaitForUiAsync(() => window.FindControl<Button>("PickLinuxMountFolder")!.IsEffectivelyEnabled,
                            deadline.Token);
                        await Dispatcher.UIThread.InvokeAsync(() =>
                            Assert.Equal("マウント処理を終了しました。", window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text));

                        // Exercise an ordinary OS-driven unmount too. The product must notice
                        // that the native loop exited without a UI or login cancellation.
                        using var externalDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(24));
                        await Dispatcher.UIThread.InvokeAsync(() =>
                        {
                            window.FindControl<TextBox>("LinuxMountPassword")!.Text = volumeSecret;
                            Click(window, "MountLinux");
                        });
                        await WaitForUiAsync(() => window.FindControl<TextBlock>("Status")!.Text == "読み取り専用でマウントしました。",
                            externalDeadline.Token);
                        Assert.Equal(0, await MountToolAsync("mountpoint", "-q", mount));
                        Assert.Equal(0, await MountToolAsync("fusermount3", "-u", mount));
                        await WaitForUiAsync(() => window.FindControl<SelectableTextBlock>("LinuxMountStatus")!.Text == $"状態を確認できません: {mount}"
                            && window.FindControl<Button>("PickLinuxMountFolder")!.IsEffectivelyEnabled
                            && !window.FindControl<Button>("UnmountLinux")!.IsEffectivelyEnabled, externalDeadline.Token);
                        Assert.Equal(32, await MountToolAsync("mountpoint", "-q", mount));
                        Assert.False(mountedLogin.IsCancellationRequested);
                        Console.WriteLine("V8_LINUX_UI_EXTERNAL_DETACH_OBSERVED");
                    }
                    else
                    {
                        mountedLogin.Cancel();
                        await WaitForUiAsync(() => !window.IsVisible, deadline.Token);
                        // A nonzero mountpoint exit is not necessarily an unmounted
                        // directory (e.g. transient stat failure during native teardown).
                        // Wait only for the documented unmounted exit code, bounded by
                        // the existing deadline, then verify the directory remains.
                        int result;
                        while ((result = await MountToolAsync("mountpoint", "-q", mount)) != 32)
                        {
                            Assert.Contains(result, new[] { 0, 1 });
                            await Task.Delay(25, deadline.Token);
                        }
                        Assert.True(Directory.Exists(mount));
                    }
                    Assert.Equal(32, await MountToolAsync("mountpoint", "-q", mount));
                    Console.WriteLine($"V8_LINUX_UI_NATIVE_CLEAN {iteration}");
                }
                finally
                {
                    await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                }

                static void Click(Window view, string name)
                {
                    var button = view.FindControl<Button>(name)!;
                    Assert.True(button.IsEffectivelyEnabled);
                    button.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                }
                static async Task WaitForUiAsync(Func<bool> predicate, CancellationToken stop)
                {
                    while (!await Dispatcher.UIThread.InvokeAsync(predicate))
                        await Task.Delay(25, stop);
                }
            }

            static Task StartDesktopAsync(CancellationToken stop)
            {
                var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var thread = new Thread(() =>
                {
                    try
                    {
                        AppBuilder.Configure<ReadonlyMountFixtureApplication>().UsePlatformDetect().SetupWithoutStarting();
                        ready.TrySetResult();
                        Dispatcher.UIThread.MainLoop(stop);
                    }
                    catch (Exception error) { ready.TrySetException(error); }
                }) { IsBackground = true };
                thread.Start();
                return ready.Task;
            }

            (Process, Task<string>) LaunchWeb(int port, bool paired)
            {
                var spec = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
                    WorkingDirectory = Path.GetDirectoryName(web)! };
                spec.ArgumentList.Add(web);
                spec.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                spec.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToHexString(jwtKey);
                spec.Environment["CistaNas__DataRoot"] = work;
                spec.Environment["CistaNas__Database__Provider"] = "sqlite";
                spec.Environment["CistaNas__Storage__Provider"] = "local";
                spec.Environment["CistaNas__Backup__Enabled"] = "false";
                spec.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                spec.Environment["PrivateV8OwnerPair__Enabled"] = paired ? "true" : "false";
                if (paired)
                {
                    spec.Environment["AllowedHosts"] = named ? "localhost" : "127.0.0.1";
                    spec.Environment["PrivateV8OwnerPair__NamedLoopback"] = named ? "true" : "false";
                }
                spec.Environment["PrivateV8OwnerPair__Workspace"] = root.FullName;
                spec.Environment["PrivateV8OwnerPair__Port"] = port.ToString();
                spec.Environment["PrivateV8OwnerPair__Volume"] = volume.ToString("D");
                spec.Environment["PrivateV8OwnerPair__Epoch"] = "1";
                spec.Environment["PrivateV8OwnerPair__CatalogRevision"] = pairedRevision.ToString(System.Globalization.CultureInfo.InvariantCulture);
                spec.Environment["PrivateV8OwnerPair__Owner"] = owner;
                spec.Environment["PrivateV8OwnerPair__OwnerFingerprint"] = ownerPin.Fingerprint;
                var process = Process.Start(spec)!;
                return (process, CaptureAsync(process));
            }
            async Task<string> CaptureAsync(Process p)
            {
                var stdout = SelectedLinesAsync(p.StandardOutput);
                var stderr = SelectedLinesAsync(p.StandardError);
                return (await stdout) + (await stderr);
            }

            async Task<string> SelectedLinesAsync(StreamReader reader)
            {
                // Drain both pipes. Keep only bounded non-payload startup observations.
                var selected = new System.Text.StringBuilder();
                while (await reader.ReadLineAsync() is { } line)
                {
                    if (selected.Length >= 4096) continue;
                    string? observation = null;
                    if (line.Contains("Now listening on: https://127.0.0.1:", StringComparison.Ordinal))
                        observation = "loopback TLS listener logged";
                    else if (line.Contains("Application started.", StringComparison.Ordinal))
                        observation = "application started";
                    else if (line.Contains("Application is shutting down", StringComparison.Ordinal))
                        observation = "application stopping";
                    else if (line.Contains("Unable to resolve service for type", StringComparison.Ordinal)
                        && line.Contains("CistaNAS.Web.Services.VolumeService", StringComparison.Ordinal)
                        && line.Contains("CistaNAS.Web.Authorization.CistaAuthorizationHandler", StringComparison.Ordinal))
                        observation = "authorization handler DI: missing VolumeService activating CistaAuthorizationHandler";
                    else if (line.Contains("serve-pair.lock", StringComparison.Ordinal))
                        observation = "dedicated lease serve-pair.lock mentioned";
                    else if (line.Contains("Use the dedicated read-only Program profile", StringComparison.Ordinal))
                        observation = "Use the dedicated read-only Program profile";
                    else if (line.Contains("Unhandled exception.", StringComparison.Ordinal)
                        || line.Contains("An unhandled exception was thrown by the application", StringComparison.Ordinal))
                        observation = "unhandled exception marker (payload suppressed)";
                    if (observation is not null) selected.AppendLine(observation);
                }
                return selected.ToString();
            }
            async Task WaitForProgramAsync(Process p, Task<string> output, Uri endpoint, bool paired)
            {
                using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                using var client = new HttpClient(TrustFixture(namedCert)) { BaseAddress = endpoint };
                var elapsed = Stopwatch.StartNew();
                string last = "none";
                var observations = new HashSet<string>(StringComparer.Ordinal);
                try
                {
                    while (!wait.IsCancellationRequested)
                    {
                        if (p.HasExited) throw new IOException("Actual Program exited early: " + await output);
                        try
                        {
                            using var response = await client.GetAsync("/api/v8/owner/volumes", wait.Token);
                            last = $"validated HTTPS HTTP {(int)response.StatusCode}";
                            if (observations.Count < 8 && observations.Add(last))
                                Console.WriteLine($"V8_REAL_PROGRAM_READINESS {elapsed.ElapsedMilliseconds}ms {last}");
                            if (response.StatusCode == HttpStatusCode.Unauthorized) return;
                        }
                        catch (HttpRequestException error)
                        {
                            var root = error.GetBaseException();
                            last = $"HTTPS transport {error.HttpRequestError}/{root.GetType().Name}";
                            if (observations.Count < 8 && observations.Add(last))
                                Console.WriteLine($"V8_REAL_PROGRAM_READINESS {elapsed.ElapsedMilliseconds}ms {last}");
                        }
                        await Task.Delay(100, wait.Token);
                    }
                }
                catch (OperationCanceledException) when (wait.IsCancellationRequested) { }
                throw new IOException($"Actual Program did not report the paired reader; last observation: {last}.");
            }
            async Task StopProgramAsync(Process p)
            {
                if (!p.HasExited)
                {
                    Assert.Equal(0, await MountToolAsync("kill", "-TERM", p.Id.ToString()));
                    await p.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(20)).Token);
                    Assert.Equal(0, p.ExitCode);
                }
            }
            static int FreeLoopbackPort()
            {
                using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                return ((IPEndPoint)listener.LocalEndpoint).Port;
            }
        }

        async Task RunChildMountAsync(Uri origin, bool writable, Func<Process, CancellationToken, Task> use,
            string? namedTestCa = null)
        {
            Assert.Equal("https", origin.Scheme);
            Assert.Equal(namedTestCa is null ? "127.0.0.1" : "localhost", origin.Host);
            var argv = new[] { "dotnet", cli, namedTestCa is not null ? "--v8-owner-loopback-hostname"
                : writable ? "--v8-owner-read-write" : "--v8-owner", origin.ToString(), owner,
                deployment.ToString("D"), volume.ToString("D"), ownerPin.Fingerprint, mount };
            var spec = new ProcessStartInfo("script")
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            };
            foreach (string argument in new[] { "-q", "-e", "-f", "-E", "never", "-c",
                string.Join(" ", argv.Select(ShellQuote)), "/dev/null" }) spec.ArgumentList.Add(argument);
            // Real normal certificate verification in the CLI process: add only this public
            // test CA to that subprocess, without editing any user/system trust store.
            spec.Environment["SSL_CERT_FILE"] = namedTestCa ?? caPem;
            spec.Environment["SSL_CERT_DIR"] = trustDir;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(55));
            using var child = Process.Start(spec) ?? throw new IOException("Could not launch the actual CLI in its private PTY.");
            string cliPhase = "account prompt";
            try
            {
                await PromptAsync(child, "Account password: ", accountPassword, deadline.Token);
                cliPhase = "volume unlock prompt";
                await PromptAsync(child, "V8 volume password: ", volumeSecret, deadline.Token);
                cliPhase = "post-unlock before observed kernel mount";
                while (await MountToolAsync("mountpoint", "-q", mount) != 0)
                {
                    if (child.HasExited) throw new IOException($"V8 CLI exited before mounting: {child.ExitCode}");
                    await Task.Delay(80, deadline.Token);
                }
                await use(child, deadline.Token);
                Assert.Equal(0, await MountToolAsync("fusermount3", "-u", mount));
                await child.WaitForExitAsync(deadline.Token);
                Assert.Equal(0, child.ExitCode);
            }
            catch when (child.HasExited)
            {
                // The previous prompts have already been consumed. Filter the remaining
                // PTY and stderr; never emit raw child text, input, names or paths.
                var capture = await Task.WhenAll(ClassifyCliTailAsync(child.StandardOutput),
                    ClassifyCliTailAsync(child.StandardError));
                var signals = capture.SelectMany(x => x).Distinct().ToArray();
                Console.WriteLine($"V8_REAL_CLI_EXIT {child.ExitCode} phase={cliPhase}; class={(signals.Length == 0 ? "no recognized diagnostic" : string.Join(", ", signals))}");
                throw;
            }
            finally
            {
                if (await MountToolAsync("mountpoint", "-q", mount) == 0) await MountToolAsync("fusermount3", "-u", mount);
                if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
            }
        }

        static async Task<IReadOnlyCollection<string>> ClassifyCliTailAsync(StreamReader stream)
        {
            var matches = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < 64 && await stream.ReadLineAsync() is { } line; ++i)
            {
                if (line.Contains("failed to open /dev/fuse", StringComparison.OrdinalIgnoreCase))
                    matches.Add(line.Contains("Permission denied", StringComparison.OrdinalIgnoreCase)
                        ? "native /dev/fuse access denied" : "native /dev/fuse open failed");
                else if (line.Contains("failed to mount", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("fusermount3:", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("mounting failed", StringComparison.OrdinalIgnoreCase))
                    matches.Add(line.Contains("Operation not permitted", StringComparison.OrdinalIgnoreCase)
                        ? "native mount not permitted" : "native fuse mount tool error");
                else if (line.Contains("fuse: device not found", StringComparison.OrdinalIgnoreCase))
                    matches.Add("native FUSE device unavailable");
                else if (line.Contains("libfuse3 could not be loaded", StringComparison.OrdinalIgnoreCase))
                    matches.Add("native libfuse3 load error");
                else if (line.Contains("The verified namespace is unavailable", StringComparison.OrdinalIgnoreCase))
                    matches.Add("verified owner namespace unavailable");
                else if (line.Contains("The V8 owner is not enrolled", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("V8 owner identity is unavailable", StringComparison.OrdinalIgnoreCase))
                    matches.Add("owner identity unavailable");
                else if (line.Contains("V8 owner volume is unavailable", StringComparison.OrdinalIgnoreCase))
                    matches.Add("exact owner volume unavailable");
                else if (line.Contains("authentication tag", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("password does not", StringComparison.OrdinalIgnoreCase))
                    matches.Add("local unlock authentication error");
                else if (line.Contains("401 (Unauthorized)", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("404 (Not Found)", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("429 (Too Many Requests)", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("500 (Internal Server Error)", StringComparison.OrdinalIgnoreCase))
                    matches.Add(line.Contains("401") ? "owner endpoint HTTP401" : line.Contains("404") ? "owner endpoint HTTP404"
                        : line.Contains("429") ? "owner endpoint HTTP429" : "owner endpoint HTTP500");
                else if (line.Contains("Mount failed:", StringComparison.Ordinal))
                    matches.Add("mount failed without recognized class");
            }
            return matches;
        }

        static async Task RequireSavePromptAsync(Process child, string prompt, string secret, Task dirty, CancellationToken ct)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var waiting = PromptAsync(child, prompt, secret, stop.Token);
            await Task.WhenAny(waiting, dirty);
            if (waiting.IsCompleted) { await waiting; return; }
            stop.Cancel();
            try { await waiting; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            await dirty; // Fail with the real kernel exception rather than a prompt timeout.
            throw new IOException("The kernel write completed without the expected save prompt.");
        }

        static async Task PromptAsync(Process child, string prompt, string secret, CancellationToken ct)
        {
            string seen = "";
            char[] one = new char[1];
            while (await child.StandardOutput.ReadAsync(one.AsMemory(), ct) == 1)
            {
                seen = (seen + one[0]);
                if (seen.Length > prompt.Length) seen = seen[^prompt.Length..];
                if (seen != prompt) continue;
                await child.StandardInput.WriteLineAsync(secret.AsMemory(), ct);
                await child.StandardInput.FlushAsync(ct);
                return;
            }
            throw new IOException("The child CLI did not reach its expected manual prompt.");
        }

        static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

        HttpClientHandler TrustFixture(X509Certificate2? expected = null) => new()
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && CryptographicOperations.FixedTimeEquals(peer.GetCertHash(HashAlgorithmName.SHA256), (expected ?? cert).GetCertHash(HashAlgorithmName.SHA256))
        };
        WebApplication BuildHttps(bool writes, bool createNamed = false)
        {
            const string issuer = "sequential-commit-fixture";
            const string audience = "sequential-commit-loopback-client";
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
            builder.Configuration["AllowedHosts"] = "127.0.0.1";
            builder.WebHost.ConfigureKestrel(o =>
            {
                o.Limits.MaxRequestBodySize = 2L * 1024 * 1024;
                o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert!));
            });
            string path = dbPath;
            var options = new CistaNasOptions
            {
                DataRoot = root.FullName,
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
            };
            options.V8.DeploymentId = deployment;
            options.Jwt.Issuer = issuer;
            options.Jwt.Audience = audience;
            options.Jwt.AccessTokenMinutes = 5;
            options.V8.EnrollmentEnabled = true;
            options.V8.ReceiverSlotManagementEnabled = true;
            builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
            builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
            builder.Services.AddCistaNasServices(options);
            builder.Services.AddScoped<V8VolumeBootstrap>();
            builder.Services.AddScoped<V8SigningIdentityRegistry>();
            builder.Services.AddScoped<V8VolumeSlotRegistry>();
            builder.Services.AddScoped<V8SignedAttachmentService>();
            builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
                new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
                sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
            {
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(jwtKey),
                    ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                    ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
                };
            });
            builder.Services.AddAuthorization();
            builder.Services.AddRateLimiter(o =>
            {
                o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
                o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
            });
            var app = builder.Build();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRateLimiter();
            app.MapCistaNasApi(app.MapGroup("/api/v1"));
            app.MapV8SigningIdentity(deployment);
            app.MapV8OwnerVolumes(deployment);
            app.MapV8ReceiverSlots(deployment);
            app.MapV8NamespaceReads(deployment, storage);
            app.MapV8PinnedFileReads(deployment, storage);
            if (createNamed) app.MapV8NamedAdmittedFileWrites(deployment, storage);
            if (multi && createNamed)
            {
                app.MapV8NamespaceDirectories(deployment);
                app.MapV8NamespaceChildDirectories(deployment);
                app.MapV8NamedDeeperAdmittedFileWrites(deployment, storage);
            }
            if (writes) app.MapV8SignedAdmittedFileWrites(deployment, storage);
            return app;
        }


    }

    public sealed class ReadonlyMountFixtureApplication : Application
    {
        public override void Initialize() => Styles.Add(new FluentTheme());
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenExistingReadWrite([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FlushExistingHandle(SafeFileHandle handle);

    private static Uri Origin(WebApplication host)
        => new(Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses));

    private static async Task<int> MountToolAsync(string tool, params string[] arguments)
    {
        var spec = new ProcessStartInfo(tool) { UseShellExecute = false };
        foreach (string arg in arguments) spec.ArgumentList.Add(arg);
        using var proc = Process.Start(spec) ?? throw new IOException("Could not start a local mount command.");
        await proc.WaitForExitAsync();
        return proc.ExitCode;
    }

    private static X509Certificate2 CreateServerCertificate(string caPem, bool namedOnly = false)
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=CistaNAS isolated fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddMinutes(-2), now.AddMinutes(30));
        File.WriteAllText(caPem, ca.ExportCertificatePem());
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(namedOnly ? "CN=localhost" : "CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        if (namedOnly) names.AddDnsName("localhost");
        else names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var leaf = request.Create(ca, now.AddMinutes(-1), now.AddMinutes(20), RandomNumberGenerator.GetBytes(16));
        using var linked = leaf.CopyWithPrivateKey(key);
        byte[] pfx = linked.Export(X509ContentType.Pkcs12);
        try { return X509CertificateLoader.LoadPkcs12(pfx, string.Empty); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }
}
