using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class ServerVolumeCanonicalMountQualificationTests
{
    [Fact]
    public Task TwoRealVolumesReopenWithOnlyPublishedAccountGeneration()
        => VerifyAsync((root, qualified) => TestHelper.BuildTestServices(existingDataRoot: root,
            canonicalWrapReadQualification: qualified), CaptureLocalPairAsync, "SQLITE");

    internal static async Task VerifyAsync(
        Func<string?, bool, (IServiceProvider sp, string dataRoot)> buildLive,
        Func<string, Task<(IServiceProvider sp, string dataRoot)>> captureRestore,
        string providerName, Func<string, string, string, string, byte[], Task>? exerciseStock = null)
    {
        const string user = "canonical-fixture", oldPassword = "fixture-old9!", newPassword = "fixture-new9!";
        const string blocker = "legacy-wrap-blocker";
        string[] names = ["wrap-a", "wrap-b"];
        var files = names.Select((volume, i) => (
            Volume: volume,
            Content: new[] { Bytes(5 * 1024 * 1024 + 37, 100 + i), Bytes(4133, 200 + i) })).ToArray();
        var start = buildLive(null, false);
        string root = start.dataRoot;
        string? restoredRoot = null, priorRoot = null;
        try
        {
            await using (var provider = (ServiceProvider)start.sp)
            {
                using var scope = provider.CreateScope();
                var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                Assert.True((await accounts.CreateAsync(new ApplicationUser { UserName = user }, oldPassword)).Succeeded);
                Assert.True((await accounts.CreateAsync(new ApplicationUser { UserName = "canonical-guest" }, "fixture-guest9!")).Succeeded);
                var volumes = provider.GetRequiredService<VolumeService>();
                var service = scope.ServiceProvider.GetRequiredService<FileService>();
                foreach (var row in files)
                {
                    await volumes.CreateAsync(row.Volume, user, oldPassword, encrypted: true);
                    for (int i = 0; i < row.Content.Length; i++)
                    {
                        using var source = new MemoryStream(row.Content[i], writable: false);
                        await service.UploadAsync(row.Volume, $"fixture-{i}.bin", source, source.Length);
                    }
                    await AssertFilesAsync(service, row.Volume, row.Content);
                    await volumes.LockAsync(row.Volume, user);
                }
                // Rehearse an older server-encrypted header without a stable
                // volume ID; assignment on the independent candidate must not
                // change any existing file ciphertext or plaintext.
                var metadata = provider.GetRequiredService<VolumeMetadataStore>();
                var oldHeader = Assert.IsType<VolumeHeader>(await metadata.LoadAsync(names[0]));
                oldHeader.VolumeId = null;
                await metadata.SaveAsync(names[0], oldHeader);
                await volumes.MountAsync(names[0], user, oldPassword);
                await AssertFilesAsync(service, names[0], files[0].Content);
                await volumes.LockAsync(names[0], user);
            }

            // Take a genuinely independent prior pair before importing any
            // wrap. Preserve the prior copied objects and DB until the fixture ends.
            var prior = await captureRestore(root);
            priorRoot = prior.dataRoot;
            // Stopped isolated fixture, not a runtime import entry point.
            var cut = buildLive(root, false);
            await using (var provider = (ServiceProvider)cut.sp)
            {
                await using (var priorProvider = (ServiceProvider)prior.sp)
                {
                    await using var liveScope = provider.CreateAsyncScope();
                    await using var priorScope = priorProvider.CreateAsyncScope();
                    var retainedDb = priorScope.ServiceProvider.GetRequiredService<AppDbContext>();
                    var retainedStorage = priorProvider.GetRequiredService<IStorageProvider>();
                    var candidateDb = liveScope.ServiceProvider.GetRequiredService<AppDbContext>();
                    var candidateStorage = provider.GetRequiredService<IStorageProvider>();
                    var priorReport = await ServerVolumeCanonicalPairVerifier.VerifyAsync(retainedDb, retainedStorage,
                        candidateDb, candidateStorage, true);
                    Assert.Equal(2, priorReport.Volumes);
                    await Assert.ThrowsAsync<InvalidDataException>(() =>
                        ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(retainedDb, retainedStorage, default));
                    Console.WriteLine($"CANONICAL_WRAP_{providerName}_PRIOR_PAIR VOLUMES=2 OBJECTS={priorReport.Objects} AUTHORITY={priorReport.AuthoritySha256} OBJECT_SET={priorReport.ObjectSetSha256} RETAINED");
                    var cutover = await ServerVolumeCanonicalStoppedCutover.ImportCandidateAsync(
                        retainedDb, retainedStorage, candidateDb, candidateStorage,
                        provider.GetRequiredService<IServiceScopeFactory>(), true, default);
                    Assert.Equal(2, cutover.Volumes);
                    Assert.Equal(priorReport.AuthoritySha256, cutover.OriginalAuthoritySha256);
                    Assert.NotEqual(cutover.OriginalAuthoritySha256, cutover.CandidateAuthoritySha256);
                    Assert.Null(Assert.IsType<VolumeHeader>(await new VolumeMetadataStore(retainedStorage)
                        .LoadAsync(names[0])).VolumeId);
                    Assert.NotNull(Assert.IsType<VolumeHeader>(await new VolumeMetadataStore(candidateStorage)
                        .LoadAsync(names[0])).VolumeId);
                    Console.WriteLine($"CANONICAL_WRAP_{providerName}_CANDIDATE_CUTOVER VOLUMES=2 DATA_OBJECTS={cutover.DataObjects} UNCHANGED_DATA={cutover.UnchangedDataSha256} OLD_ID_ASSIGNED SOURCE_RETAINED");
                }
                // Deliberately introduce a synthetic legacy blocker in the
                // independent candidate to test refusal of mixed authority.
                var legacy = provider.GetRequiredService<VolumeService>();
                await legacy.CreateAsync(blocker, user, oldPassword, encrypted: true);
                await legacy.LockAsync(blocker, user);
                await Assert.ThrowsAsync<VolumeException>(() =>
                    provider.GetRequiredService<VolumeService>().MountAsync(names[0], user, oldPassword));
            }

            var active = buildLive(root, true);
            await using (var provider = (ServiceProvider)active.sp)
            {
                using var scope = provider.CreateScope();
                var volumes = provider.GetRequiredService<VolumeService>();
                var service = scope.ServiceProvider.GetRequiredService<FileService>();
                foreach (var row in files)
                {
                    await volumes.MountAsync(row.Volume, user, oldPassword);
                    await AssertFilesAsync(service, row.Volume, row.Content);
                    // An effective RAM header cannot be written back as a
                    // legacy password authority by any metadata save.
                    var projected = await volumes.GetVolumeHeaderAsync(row.Volume);
                    Assert.True(projected.HasUserAccess(user));
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        provider.GetRequiredService<VolumeMetadataStore>().SaveAsync(row.Volume, projected));
                    await volumes.LockAsync(row.Volume, user);
                }
                await Assert.ThrowsAsync<VolumeException>(() => volumes.GrantAccessAsync(names[0], user,
                    oldPassword + "!", "canonical-guest", "fixture-guest9!"));
                await volumes.GrantAccessAsync(names[0], user, oldPassword, "canonical-guest", "fixture-guest9!");
                await volumes.MountAsync(names[0], "canonical-guest", "fixture-guest9!");
                await AssertFilesAsync(service, names[0], files[0].Content);
                await volumes.LockAsync(names[0], user);
                await volumes.SetUserQuotaAsync(names[0], user, "canonical-guest", 1024 * 1024);
                var quotaRaw = Assert.IsType<VolumeHeader>(await provider.GetRequiredService<VolumeMetadataStore>().LoadAsync(names[0]));
                Assert.Equal(1024L * 1024, quotaRaw.UserQuotas["canonical-guest"]);
                Assert.Empty(quotaRaw.UserKeys);
                await volumes.RevokeAccessAsync(names[0], user, "canonical-guest");
                await Assert.ThrowsAsync<VolumeException>(() => volumes.MountAsync(names[0], "canonical-guest", "fixture-guest9!"));
                var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var account = Assert.IsType<ApplicationUser>(await accounts.FindByNameAsync(user));
                var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
                var rows = await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                    .Where(r => r.AccountId == account.Id).ToArrayAsync();
                Assert.Equal(2, rows.Length);
                var replacements = rows.Select(row => ServerVolumePasswordWrapPreparation.Prepare(row,
                    account.Id, user, oldPassword, newPassword, KdfSpec.LegacyPbkdf2(10_000))).ToArray();
                var publisher = new ServerVolumePasswordPublisher(provider.GetRequiredService<IServiceScopeFactory>());
                var stamp = Assert.IsType<string>(account.SecurityStamp);
                Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                    await publisher.PublishAsync(account.Id, stamp, oldPassword, newPassword, replacements[..1], default));
                // The actual account service refuses a partial legacy/canonical
                // mixture without changing Identity or either wrapped key.
                await CanonicalPasswordHttpsFixture.ExerciseAsync(provider, user, oldPassword, newPassword,
                    () => volumes.DeleteVolumeAsync(blocker, user));

                // New canonical volume through the actual create/write and
                // delete entry points. Simulate a stopped retirement before
                // deletion, then resume without losing the identity tombstone.
                const string created = "canonical-created-fixture";
                await volumes.CreateAsync(created, user, newPassword, encrypted: true);
                byte[] extra = Bytes(131109, 888);
                using (var source = new MemoryStream(extra, writable: false))
                    await service.UploadAsync(created, "fixture-0.bin", source, source.Length);
                await volumes.LockAsync(created, user);
                await volumes.MountAsync(created, user, newPassword);
                await AssertFilesAsync(service, created, [extra]);
                await volumes.LockAsync(created, user);
                var metadata = provider.GetRequiredService<VolumeMetadataStore>();
                var rawCreated = Assert.IsType<VolumeHeader>(await metadata.LoadAsync(created));
                Assert.Empty(rawCreated.UserKeys);
                Guid createdId = Guid.Parse(rawCreated.VolumeId!);
                var lifecycle = new ServerVolumePasswordWrapLifecycle(provider.GetRequiredService<IServiceScopeFactory>());
                var retiring = await lifecycle.BeginRetiringAsync(rawCreated, account.Id, default);
                await Assert.ThrowsAsync<InvalidDataException>(() => lifecycle.CompleteRetiringAsync(retiring, false, default));
                await Assert.ThrowsAsync<InvalidDataException>(() => volumes.MountAsync(created, user, newPassword));
                Assert.True(await metadata.ExistsAsync(created));
                await volumes.DeleteVolumeAsync(created, user);
                Assert.False(await metadata.ExistsAsync(created));
                var tombstone = await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking()
                    .SingleAsync(m => m.VolumeId == createdId);
                Assert.Equal(ServerVolumePasswordWrapImportMarker.Retired, tombstone.LifecycleState);
                Assert.Empty(await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                    .Where(r => r.VolumeId == createdId).ToArrayAsync());
            }

            // All fixture writers and DB contexts are stopped before this independently
            // restored pair is handed to an entirely new service provider.
            var reopened = await captureRestore(root);
            restoredRoot = reopened.dataRoot;
            await using (var provider = (ServiceProvider)reopened.sp)
            {
                ServerVolumeCanonicalDatabaseAdmission.Binding? binding = null;
                ServerVolumeCanonicalDatabaseAdmission.Claim? claim = null;
                var admission = new ServerVolumeCanonicalRuntimeAdmission(provider.GetRequiredService<IServiceScopeFactory>());
                // The reversible fixture-only copy is independently verified
                // before opening any restored volume. Real source is retained.
                var src = buildLive(root, false);
                await using (var sourceProvider = (ServiceProvider)src.sp)
                {
                    await using var sourceScope = sourceProvider.CreateAsyncScope();
                    await using var restoreScope = provider.CreateAsyncScope();
                    var sourceDb = sourceScope.ServiceProvider.GetRequiredService<AppDbContext>();
                    var restoredDb = restoreScope.ServiceProvider.GetRequiredService<AppDbContext>();
                    var sourceStorage = sourceProvider.GetRequiredService<IStorageProvider>();
                    var restoredStorage = provider.GetRequiredService<IStorageProvider>();
                    var report = await ServerVolumeCanonicalPairVerifier.VerifyAsync(sourceDb, sourceStorage,
                        restoredDb, restoredStorage, true);
                    Assert.Equal(2, report.Volumes);
                    Assert.True(report.Objects > 0);
                    Assert.Equal(2, await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(sourceDb, sourceStorage, default));
                    Assert.Equal(2, await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(restoredDb, restoredStorage, default));
                    Console.WriteLine($"CANONICAL_WRAP_{providerName}_SERVING_STATE VOLUMES=2 LEGACY_REFUSED READY_PAIR");
                    await Assert.ThrowsAsync<InvalidDataException>(() => ServerVolumeCanonicalPairVerifier.VerifyAsync(
                        sourceDb, sourceStorage, sourceDb, sourceStorage, true));
                    const string key = "wrap-a/catalog.json";
                    byte[] intact = Assert.IsType<byte[]>(await restoredStorage.ReadAsync(key));
                    try
                    {
                        byte[] changed = [.. intact, (byte)' '];
                        using var changedInput = new MemoryStream(changed, writable: false);
                        await restoredStorage.WriteAtomicAsync(key, changedInput);
                        await Assert.ThrowsAsync<InvalidDataException>(() => ServerVolumeCanonicalPairVerifier.VerifyAsync(
                            sourceDb, sourceStorage, restoredDb, restoredStorage, true));
                    }
                    finally
                    {
                        using var back = new MemoryStream(intact, writable: false);
                        await restoredStorage.WriteAtomicAsync(key, back);
                    }
                    Assert.Equal(report, await ServerVolumeCanonicalPairVerifier.VerifyAsync(sourceDb, sourceStorage,
                        restoredDb, restoredStorage, true));
                    Console.WriteLine($"CANONICAL_WRAP_{providerName}_PAIR_VERIFIER VOLUMES={report.Volumes} OBJECTS={report.Objects} AUTHORITY={report.AuthoritySha256} OBJECT_SET={report.ObjectSetSha256} WRONG_PAIR_REFUSED");
                    binding = await ServerVolumeCanonicalRuntimeAdmission.PrepareAsync(sourceDb, sourceStorage,
                        restoredDb, restoredStorage, true, default);
                    Assert.False(await sourceDb.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync());
                    await ServerVolumeCanonicalRuntimeAdmission.RequireOrdinaryStorageEmptyAsync(sourceStorage, default);
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        ServerVolumeCanonicalRuntimeAdmission.RequireOrdinaryStorageEmptyAsync(restoredStorage, default));
                    Assert.Null(await admission.TryAcquireAsync(binding, sourceStorage, default));
                    Assert.Null(await admission.TryAcquireAsync(binding with { DeploymentId = Guid.NewGuid() }, restoredStorage, default));
                    claim = Assert.IsType<ServerVolumeCanonicalDatabaseAdmission.Claim>(
                        await admission.TryAcquireAsync(binding, restoredStorage, default));
                    var second = new ServerVolumeCanonicalRuntimeAdmission(provider.GetRequiredService<IServiceScopeFactory>());
                    Assert.Null(await second.TryAcquireAsync(binding, restoredStorage, default));
                    var directDatabase = new ServerVolumeCanonicalDatabaseAdmission(provider.GetRequiredService<IServiceScopeFactory>());
                    Assert.Null(await directDatabase.TryAcquireAsync(binding.DeploymentId, restoredStorage, default));
                    Assert.False(await second.ReleaseAsync(claim, sourceStorage, writersDrained: true, default));
                    Assert.False(await second.ReleaseAsync(claim, restoredStorage, writersDrained: false, default));
                    await Assert.ThrowsAsync<InvalidDataException>(() =>
                        ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(restoredDb, restoredStorage, default));
                }
                using var scope = provider.CreateScope();
                var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var account = Assert.IsType<ApplicationUser>(await accounts.FindByNameAsync(user));
                Assert.False(await accounts.CheckPasswordAsync(account, oldPassword));
                Assert.True(await accounts.CheckPasswordAsync(account, newPassword));
                var volumes = provider.GetRequiredService<VolumeService>();
                var service = scope.ServiceProvider.GetRequiredService<FileService>();
                var metadata = provider.GetRequiredService<VolumeMetadataStore>();
                foreach (var row in files)
                {
                    await Assert.ThrowsAsync<VolumeException>(() => volumes.MountAsync(row.Volume, user, oldPassword));
                    await volumes.MountAsync(row.Volume, user, newPassword);
                    await AssertFilesAsync(service, row.Volume, row.Content);
                    var raw = Assert.IsType<VolumeHeader>(await metadata.LoadAsync(row.Volume));
                    Assert.Empty(raw.UserKeys);
                    Assert.Equal(VolumeHeader.CanonicalServerPasswordWraps, raw.ServerPasswordWrapAuthority);
                    await volumes.LockAsync(row.Volume, user);
                }
                // New independent DB scopes cannot take an interrupted
                // claim just because the original service invocation ended.
                var after = new ServerVolumeCanonicalRuntimeAdmission(provider.GetRequiredService<IServiceScopeFactory>());
                var restoredStorageForAdmission = provider.GetRequiredService<IStorageProvider>();
                Assert.NotNull(binding);
                Assert.NotNull(claim);
                Assert.Null(await after.TryAcquireAsync(binding!, restoredStorageForAdmission, default));
                Assert.True(await after.ReleaseAsync(claim!, restoredStorageForAdmission, writersDrained: true, default));
                var next = Assert.IsType<ServerVolumeCanonicalDatabaseAdmission.Claim>(
                    await after.TryAcquireAsync(binding, restoredStorageForAdmission, default));
                Assert.NotEqual(claim!.WriterId, next.WriterId);
                Assert.False(await after.ReleaseAsync(claim, restoredStorageForAdmission, writersDrained: true, default));
                Assert.True(await after.ReleaseAsync(next, restoredStorageForAdmission, writersDrained: true, default));
                Assert.Equal(2, await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(
                    scope.ServiceProvider.GetRequiredService<AppDbContext>(), restoredStorageForAdmission, default));
                Console.WriteLine($"CANONICAL_WRAP_{providerName}_DB_ADMISSION WRONG_BINDING_REFUSED SECOND_REFUSED STOPPED_VERIFY_REFUSED STALE_RELEASE_REFUSED DRAIN_RELEASE FULL_SHA");
                Console.WriteLine($"CANONICAL_WRAP_{providerName}_COMBINED_ADMISSION STORAGE_DB_MATCH SECOND_REFUSED WRONG_STORAGE_REFUSED DRAIN_RELEASE FULL_SHA");
            }
            // All restored provider scopes are stopped and both claims
            // released before the real stock subprocess opens this pair.
            if (exerciseStock is not null)
                await exerciseStock(restoredRoot!, user, newPassword, names[0], files[0].Content[0]);
            Console.WriteLine($"CANONICAL_WRAP_{providerName}_REAL_VOLUME_REOPEN VOLUMES=2 FILES=4 FULL_SHA OLD_REJECTED INDEPENDENT_PAIR ACCOUNT_ENTRY LEGACY_MIX_REFUSED GRANT_REVOKE CREATE_RETIRE_REPLAY");
        }
        finally
        {
            if (restoredRoot is not null && Directory.Exists(restoredRoot)) Directory.Delete(restoredRoot, true);
            if (priorRoot is not null && Directory.Exists(priorRoot)) Directory.Delete(priorRoot, true);
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }

        static byte[] Bytes(int count, int seed)
        {
            byte[] result = new byte[count];
            new Random(seed).NextBytes(result);
            return result;
        }
        static async Task AssertFilesAsync(FileService service, string volume, byte[][] contents)
        {
            for (int i = 0; i < contents.Length; i++)
            {
                var downloaded = await service.DownloadAsync(volume, $"fixture-{i}.bin");
                using var stream = downloaded.Stream;
                Assert.Equal(contents[i].LongLength, downloaded.Length);
                Assert.Equal(SHA256.HashData(contents[i]), await SHA256.HashDataAsync(stream));
            }
        }
    }

    private static async Task<(IServiceProvider sp, string dataRoot)> CaptureLocalPairAsync(string root)
    {
        string restoredRoot = Directory.CreateTempSubdirectory("cista-canonical-restored-").FullName;
        try
        {
            foreach (string source in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                string target = Path.Combine(restoredRoot, Path.GetRelativePath(root, source));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(source, target);
                using var original = File.OpenRead(source);
                using var copied = File.OpenRead(target);
                Assert.Equal(await SHA256.HashDataAsync(original), await SHA256.HashDataAsync(copied));
            }
            return TestHelper.BuildTestServices(existingDataRoot: restoredRoot, canonicalWrapReadQualification: true);
        }
        catch { Directory.Delete(restoredRoot, true); throw; }
    }
}
