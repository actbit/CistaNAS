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
        string providerName)
    {
        const string user = "canonical-fixture", oldPassword = "fixture-old9!", newPassword = "fixture-new9!";
        const string blocker = "legacy-wrap-blocker";
        string[] names = ["wrap-a", "wrap-b"];
        var files = names.Select((volume, i) => (
            Volume: volume,
            Content: new[] { Bytes(5 * 1024 * 1024 + 37, 100 + i), Bytes(4133, 200 + i) })).ToArray();
        var start = buildLive(null, false);
        string root = start.dataRoot;
        string? restoredRoot = null;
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
                await volumes.CreateAsync(blocker, user, oldPassword, encrypted: true);
                await volumes.LockAsync(blocker, user);
            }

            // Stopped isolated fixture, not a runtime import entry point. The
            // fresh provider sees exactly the same local objects and DB.
            var cut = buildLive(root, false);
            await using (var provider = (ServiceProvider)cut.sp)
            {
                using var scope = provider.CreateScope();
                var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var metadata = provider.GetRequiredService<VolumeMetadataStore>();
                var headers = new List<VolumeHeader>();
                foreach (string name in names)
                    headers.Add(Assert.IsType<VolumeHeader>(await metadata.LoadAsync(name)));
                var plan = await ServerVolumePasswordWrapImportPlan.PlanAsync(accounts, headers, default);
                Assert.Equal(2, plan.Count);
                await new ServerVolumePasswordWrapImportWriter(provider.GetRequiredService<IServiceScopeFactory>())
                    .ImportAsync(plan, default);
                var lifecycle = new ServerVolumePasswordWrapLifecycle(provider.GetRequiredService<IServiceScopeFactory>());
                foreach (var header in headers)
                {
                    Guid prepared = await lifecycle.BindPreparedAsync(header, default);
                    header.ServerPasswordWrapAuthority = VolumeHeader.CanonicalServerPasswordWraps;
                    header.UserKeys.Clear();
                    await metadata.SaveAsync(header.Name, header);
                    var persisted = Assert.IsType<VolumeHeader>(await metadata.LoadAsync(header.Name));
                    await lifecycle.ActivatePreparedAsync(persisted, prepared, default);
                }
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
                var auth = scope.ServiceProvider.GetRequiredService<AuthService>();
                Assert.False(await auth.ChangePasswordAsync(user, oldPassword, newPassword));
                Assert.True(await accounts.CheckPasswordAsync(account, oldPassword));
                Assert.False(await accounts.CheckPasswordAsync(account, newPassword));
                await volumes.DeleteVolumeAsync(blocker, user);
                Assert.True(await auth.ChangePasswordAsync(user, oldPassword, newPassword));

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
            }
            Console.WriteLine($"CANONICAL_WRAP_{providerName}_REAL_VOLUME_REOPEN VOLUMES=2 FILES=4 FULL_SHA OLD_REJECTED INDEPENDENT_PAIR ACCOUNT_ENTRY LEGACY_MIX_REFUSED GRANT_REVOKE CREATE_RETIRE_REPLAY");
        }
        finally
        {
            if (restoredRoot is not null && Directory.Exists(restoredRoot)) Directory.Delete(restoredRoot, true);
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
