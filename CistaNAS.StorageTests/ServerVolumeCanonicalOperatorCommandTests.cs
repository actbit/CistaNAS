using System.Diagnostics;
using System.Security.Cryptography;
using CistaNAS.Tests;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumeCanonicalOperatorCommandTests
{
    [Fact]
    public async Task ActualStockProgramImportsOnlyIndependentSQLiteCandidate()
    {
        string? program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL");
        if (program is null) return; // dedicated CI step checks the marker
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        const string user = "operator-fixture", password = "Operator-fixture9!", volume = "operator-wrap-volume";
        var source = TestHelper.BuildTestServices(applySqliteMigrations: true);
        string root = source.dataRoot;
        string candidate = Directory.CreateTempSubdirectory("canonical-operator-candidate-").FullName;
        string readyCopy = Directory.CreateTempSubdirectory("canonical-operator-ready-copy-").FullName;
        string boundCopy = Directory.CreateTempSubdirectory("canonical-operator-bound-copy-").FullName;
        string reboundCopy = Directory.CreateTempSubdirectory("canonical-operator-rebound-copy-").FullName;
        Dictionary<string, byte[]>? retainedRuntimeHashes = null;
        Dictionary<string, byte[]>? crashedOriginalHashes = null, crashedRetainedHashes = null;
        string? crashedOriginalRoot = null;
        string crashedRetained = Directory.CreateTempSubdirectory("canonical-operator-crashed-retained-").FullName;
        string crashedCandidate = Directory.CreateTempSubdirectory("canonical-operator-crashed-candidate-").FullName;
        byte[] original = new byte[1024 * 1024 + 37];
        new Random(105).NextBytes(original);
        try
        {
            await using (var provider = (ServiceProvider)source.sp)
            {
                using var scope = provider.CreateScope();
                var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                Assert.True((await users.CreateAsync(new ApplicationUser { UserName = user }, password)).Succeeded);
                Assert.True((await users.CreateAsync(new ApplicationUser { UserName = CanonicalStockRuntimeFixture.Guest },
                    CanonicalStockRuntimeFixture.GuestPassword)).Succeeded);
                var volumes = provider.GetRequiredService<VolumeService>();
                var files = scope.ServiceProvider.GetRequiredService<FileService>();
                await volumes.CreateAsync(volume, user, password, encrypted: true);
                using (var input = new MemoryStream(original, writable: false))
                    await files.UploadAsync(volume, "fixture.bin", input, input.Length);
                await volumes.LockAsync(volume, user);
                var metadata = provider.GetRequiredService<VolumeMetadataStore>();
                var old = Assert.IsType<VolumeHeader>(await metadata.LoadAsync(volume));
                old.VolumeId = null;
                await metadata.SaveAsync(volume, old);
            }
            var hashes = new Dictionary<string, byte[]>();
            foreach (string path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(root, path);
                string target = Path.Combine(candidate, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(path, target);
                using var data = File.OpenRead(path);
                hashes.Add(relative, await SHA256.HashDataAsync(data));
            }

            var refused = await RunAsync("import", confirmed: false);
            Assert.NotEqual(0, refused.ExitCode);
            Assert.Contains("explicit operator confirmation", refused.Text);
            var sameRoot = await RunAsync("import", confirmed: true, configuredRoot: root);
            Assert.NotEqual(0, sameRoot.ExitCode);
            Assert.Contains("independent and non-overlapping", sameRoot.Text);
            var sameDb = await RunAsync("import", confirmed: true, configuredDb: Path.Combine(root, "test.db"));
            Assert.NotEqual(0, sameDb.ExitCode);
            Assert.Contains("candidate DB overlaps", sameDb.Text);
            var verified = await RunAsync("verify", confirmed: true);
            Assert.Equal(0, verified.ExitCode);
            Assert.Contains("CANONICAL_WRAP_OPERATOR_VERIFIED VOLUMES=1", verified.Text);
            var legacyReady = await RunAsync("verify-canonical", confirmed: true);
            Assert.NotEqual(0, legacyReady.ExitCode);
            Assert.Contains("legacy server password volume remains", legacyReady.Text);
            var imported = await RunAsync("import", confirmed: true);
            Assert.Equal(0, imported.ExitCode);
            Assert.Contains("CANONICAL_WRAP_OPERATOR_IMPORTED_CANDIDATE VOLUMES=1", imported.Text);
            var ordinary = await RunAsync(null, confirmed: false);
            Assert.NotEqual(0, ordinary.ExitCode);
            Assert.Contains("ordinary startup is refused", ordinary.Text);

            // Original retained pair remained byte-identical, including the
            // SQLite DB and the old header with no stable volume ID.
            foreach (var (relative, hash) in hashes)
            {
                using var data = File.OpenRead(Path.Combine(root, relative));
                Assert.Equal(hash, await SHA256.HashDataAsync(data));
            }
            Assert.Equal(hashes.Keys.Order(StringComparer.Ordinal),
                Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(root, p)).Order(StringComparer.Ordinal));

            var reopened = TestHelper.BuildTestServices(existingDataRoot: candidate,
                canonicalWrapReadQualification: true, applySqliteMigrations: true);
            await using (var provider = (ServiceProvider)reopened.sp)
            {
                using var scope = provider.CreateScope();
                var volumes = provider.GetRequiredService<VolumeService>();
                var files = scope.ServiceProvider.GetRequiredService<FileService>();
                await volumes.MountAsync(volume, user, password);
                var downloaded = await files.DownloadAsync(volume, "fixture.bin");
                using (var stream = downloaded.Stream)
                {
                    Assert.Equal(original.LongLength, downloaded.Length);
                    Assert.Equal(SHA256.HashData(original), await SHA256.HashDataAsync(stream));
                }
                await volumes.LockAsync(volume, user);
            }
            // Prepare and retain a second independent canonical pair after
            // the actual stopped import and full file remount check.
            await CheckpointCandidateAsync();
            var readyHashes = new Dictionary<string, byte[]>();
            foreach (string path in Directory.EnumerateFiles(candidate, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(candidate, path);
                string target = Path.Combine(readyCopy, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(path, target);
                using var input = File.OpenRead(target);
                readyHashes.Add(relative, await SHA256.HashDataAsync(input));
            }
            var ready = await RunAsync("verify-canonical", confirmed: true, configuredPriorRoot: readyCopy);
            Assert.Equal(0, ready.ExitCode);
            Assert.Contains("CANONICAL_WRAP_OPERATOR_CANONICAL_PAIR_READY VOLUMES=1", ready.Text);
            var prepared = await RunAsync("prepare-serving", confirmed: true, configuredPriorRoot: readyCopy);
            Assert.Equal(0, prepared.ExitCode);
            Assert.Contains("CANONICAL_WRAP_OPERATOR_PREPARED_SERVING DEPLOYMENT=", prepared.Text);
            // Even a different unbound DB cannot start legacy serving on
            // storage with the prepared canonical admission marker.
            var misbound = await RunAsync(null, confirmed: false, configuredDb: Path.Combine(readyCopy, "test.db"));
            Assert.NotEqual(0, misbound.ExitCode);
            Assert.Contains("Canonical storage admission requires the verified canonical lifecycle", misbound.Text);
            Assert.Equal(readyHashes.Keys.Order(StringComparer.Ordinal),
                Directory.EnumerateFiles(readyCopy, "*", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(readyCopy, p)).Order(StringComparer.Ordinal));
            foreach (var (relative, hash) in readyHashes)
            {
                using var input = File.OpenRead(Path.Combine(readyCopy, relative));
                Assert.Equal(hash, await SHA256.HashDataAsync(input));
            }
            // A second stopped restore now includes the exact durable DB
            // binding and closed storage marker, not just volume objects.
            await CheckpointCandidateAsync();
            foreach (string path in Directory.EnumerateFiles(candidate, "*", SearchOption.AllDirectories))
            {
                string target = Path.Combine(boundCopy, Path.GetRelativePath(candidate, path));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(path, target);
            }
            string marker = Path.Combine(boundCopy, CanonicalStorageAdmission.Key);
            byte[] markerBytes = await File.ReadAllBytesAsync(marker);
            try
            {
                await File.WriteAllBytesAsync(marker, [.. markerBytes, (byte)' ']);
                var badMarker = await RunAsync("verify-canonical", confirmed: true, configuredPriorRoot: boundCopy);
                Assert.NotEqual(0, badMarker.ExitCode);
                Assert.Contains("canonical storage admission", badMarker.Text, StringComparison.OrdinalIgnoreCase);
            }
            finally { await File.WriteAllBytesAsync(marker, markerBytes); }
            var boundReady = await RunAsync("verify-canonical", confirmed: true, configuredPriorRoot: boundCopy);
            Assert.Equal(0, boundReady.ExitCode);
            Assert.Contains("CANONICAL_WRAP_OPERATOR_CANONICAL_PAIR_READY VOLUMES=1", boundReady.Text);
            Assert.Equal(markerBytes, await File.ReadAllBytesAsync(marker));
            Assert.False(File.Exists(Path.Combine(boundCopy, "test.db-wal")));
            Assert.False(File.Exists(Path.Combine(boundCopy, "test.db-shm")));
            Console.WriteLine("CANONICAL_WRAP_ACTUAL_PROGRAM_CANDIDATE STOP_REQUIRED VERIFY IMPORT OLD_SOURCE_UNCHANGED FULL_SHA ORDINARY_REFUSED ALIASED_ROOT_DB_REFUSED CANONICAL_PAIR_READY LEGACY_PAIR_REFUSED PREPARED_BINDING_WRONG_DB_REFUSED BOUND_PAIR_MARKER_VERIFIED");
            await CanonicalStockRuntimeFixture.ExerciseAsync(program, candidate, user, password, volume, original, async () =>
            {
                await CheckpointCandidateAsync();
                var retainedState = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(new LocalStorageProvider(candidate), default);
                Assert.NotNull(retainedState);
                Assert.Null(retainedState!.State.WriterId);
                retainedRuntimeHashes = new Dictionary<string, byte[]>();
                foreach (string path in Directory.EnumerateFiles(candidate, "*", SearchOption.AllDirectories))
                {
                    string relative = Path.GetRelativePath(candidate, path);
                    string target = Path.Combine(reboundCopy, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    File.Copy(path, target);
                    using var input = File.OpenRead(path);
                    retainedRuntimeHashes.Add(relative, await SHA256.HashDataAsync(input));
                }
                var rebound = await RunAsync("rebind-serving-candidate", confirmed: true,
                    configuredRoot: reboundCopy, configuredPriorRoot: candidate);
                Assert.Equal(0, rebound.ExitCode);
                Assert.Contains("CANONICAL_WRAP_OPERATOR_REBOUND_CANDIDATE", rebound.Text);
                var reboundState = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(new LocalStorageProvider(reboundCopy), default);
                Assert.NotNull(reboundState);
                Assert.NotEqual(retainedState.State.DeploymentId, reboundState!.State.DeploymentId);
                Assert.NotEqual(retainedState.State.StorageIdentitySha256, reboundState.State.StorageIdentitySha256);
                Assert.Null(reboundState.State.WriterId);
                return reboundCopy;
            }, crashRecoveryCopy: async (crashedRoot, claim) =>
            {
                // The exact fixture child has exited. Never checkpoint or
                // repair the crashed original DB or storage; copy its stopped
                // DB and WAL together, checkpoint only an independent copy.
                crashedOriginalRoot = crashedRoot;
                crashedOriginalHashes = await CopyAndHashAsync(crashedRoot, crashedRetained);
                await CheckpointCandidateAsync(crashedRetained);
                crashedRetainedHashes = await CopyAndHashAsync(crashedRetained, crashedCandidate);
                var refused = await RunAsync("verify-canonical", confirmed: true, configuredRoot: crashedCandidate,
                    configuredPriorRoot: crashedRetained);
                Assert.NotEqual(0, refused.ExitCode);
                Assert.Contains("no admitted writer", refused.Text, StringComparison.OrdinalIgnoreCase);
                var noTakeover = await RunAsync(null, confirmed: false, configuredRoot: crashedCandidate, canonicalServing: true);
                Assert.NotEqual(0, noTakeover.ExitCode);
                Assert.Contains("no admitted writer", noTakeover.Text, StringComparison.OrdinalIgnoreCase);
                var wrong = await RunAsync("recover-crashed-candidate", confirmed: true, configuredRoot: crashedCandidate,
                    configuredPriorRoot: crashedRetained, recoveryClaim: claim with { WriterId = Guid.NewGuid() });
                Assert.NotEqual(0, wrong.ExitCode);
                Assert.Contains("exact separately confirmed recovery claim", wrong.Text, StringComparison.OrdinalIgnoreCase);
                var recovered = await RunAsync("recover-crashed-candidate", confirmed: true, configuredRoot: crashedCandidate,
                    configuredPriorRoot: crashedRetained, recoveryClaim: claim);
                Assert.Equal(0, recovered.ExitCode);
                Assert.Contains("CANONICAL_WRAP_OPERATOR_RECOVERED_CRASHED_CANDIDATE", recovered.Text);
                var oldState = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(new LocalStorageProvider(crashedRetained), default);
                var newState = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(new LocalStorageProvider(crashedCandidate), default);
                Assert.NotNull(oldState); Assert.NotNull(newState);
                Assert.Equal(claim.WriterId, oldState!.State.WriterId);
                Assert.NotEqual(claim.DeploymentId, newState!.State.DeploymentId);
                Assert.Null(newState.State.WriterId);
                return crashedCandidate;
            });
            Assert.NotNull(crashedOriginalRoot);
            Assert.NotNull(crashedOriginalHashes);
            Assert.NotNull(crashedRetainedHashes);
            await AssertUnchangedAsync(crashedOriginalRoot!, crashedOriginalHashes!);
            await AssertUnchangedAsync(crashedRetained, crashedRetainedHashes!);
            Console.WriteLine("CANONICAL_WRAP_CRASH_ORIGINAL_ALL_FILES_UNCHANGED EXACT_WRONG_CLAIM_REFUSED NO_AUTO_TAKEOVER");
            Assert.NotNull(retainedRuntimeHashes);
            Assert.Equal(retainedRuntimeHashes!.Keys.Order(StringComparer.Ordinal),
                Directory.EnumerateFiles(candidate, "*", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(candidate, p)).Order(StringComparer.Ordinal));
            foreach (var (relative, hash) in retainedRuntimeHashes)
            {
                using var input = File.OpenRead(Path.Combine(candidate, relative));
                Assert.Equal(hash, await SHA256.HashDataAsync(input));
            }
            Console.WriteLine("CANONICAL_WRAP_REBOUND_ORIGINAL_ALL_FILES_UNCHANGED");
        }
        finally
        {
            Directory.Delete(crashedCandidate, true);
            Directory.Delete(crashedRetained, true);
            Directory.Delete(reboundCopy, true);
            Directory.Delete(boundCopy, true);
            Directory.Delete(readyCopy, true);
            Directory.Delete(candidate, true);
            Directory.Delete(root, true);
        }

        async Task CheckpointCandidateAsync(string? checkpointRoot = null)
        {
            string targetRoot = checkpointRoot ?? candidate;
            using (var sqlite = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                { DataSource = Path.Combine(targetRoot, "test.db"), Pooling = false }.ConnectionString))
            {
                await sqlite.OpenAsync();
                using var checkpoint = sqlite.CreateCommand();
                checkpoint.CommandText = "PRAGMA wal_checkpoint(TRUNCATE)";
                using var result = await checkpoint.ExecuteReaderAsync();
                Assert.True(await result.ReadAsync());
                Assert.Equal(0L, result.GetInt64(0));
            }
            Assert.False(File.Exists(Path.Combine(targetRoot, "test.db-wal")));
            Assert.False(File.Exists(Path.Combine(targetRoot, "test.db-shm")));
        }

        static async Task<Dictionary<string, byte[]>> CopyAndHashAsync(string sourcePath, string targetPath)
        {
            var hashes = new Dictionary<string, byte[]>();
            foreach (string path in Directory.EnumerateFiles(sourcePath, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(sourcePath, path);
                string target = Path.Combine(targetPath, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(path, target);
                using var input = File.OpenRead(path);
                hashes.Add(relative, await SHA256.HashDataAsync(input));
            }
            return hashes;
        }

        static async Task AssertUnchangedAsync(string sourcePath, Dictionary<string, byte[]> hashes)
        {
            Assert.Equal(hashes.Keys.Order(StringComparer.Ordinal),
                Directory.EnumerateFiles(sourcePath, "*", SearchOption.AllDirectories)
                    .Select(p => Path.GetRelativePath(sourcePath, p)).Order(StringComparer.Ordinal));
            foreach (var (relative, hash) in hashes)
            {
                using var input = File.OpenRead(Path.Combine(sourcePath, relative));
                Assert.Equal(hash, await SHA256.HashDataAsync(input));
            }
        }

        async Task<(int ExitCode, string Text)> RunAsync(string? command, bool confirmed,
            string? configuredRoot = null, string? configuredDb = null, string? configuredPriorRoot = null,
            ServerVolumeCanonicalPairVerifier.CrashedClaim? recoveryClaim = null, bool canonicalServing = false)
        {
            var start = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.ArgumentList.Add(program);
            if (command is not null)
            {
                start.ArgumentList.Add("--canonical-wrap-candidate-command=" + command);
                start.ArgumentList.Add("--canonical-wrap-confirm-stopped-retained=" + (confirmed ? "true" : "false"));
                start.ArgumentList.Add("--canonical-wrap-prior-provider=sqlite");
                string priorPath = configuredPriorRoot ?? root;
                start.ArgumentList.Add("--canonical-wrap-prior-storage-root=" + priorPath);
                start.ArgumentList.Add("--canonical-wrap-prior-connection=Data Source=" + Path.Combine(priorPath, "test.db"));
                if (recoveryClaim is not null)
                {
                    start.ArgumentList.Add("--canonical-wrap-recovery-deployment=" + recoveryClaim.DeploymentId.ToString("N"));
                    start.ArgumentList.Add("--canonical-wrap-recovery-writer=" + recoveryClaim.WriterId.ToString("N"));
                    start.ArgumentList.Add("--canonical-wrap-recovery-revision=" + recoveryClaim.Revision.ToString("N"));
                }
            }
            start.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
            start.Environment["CistaNas__Network__SchemeMode"] = "http";
            start.Environment["CistaNas__DataRoot"] = configuredRoot ?? candidate;
            start.Environment["CistaNas__Database__Provider"] = "sqlite";
            start.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = canonicalServing ? "true" : "false";
            start.Environment["CistaNas__Database__ConnectionString"] = configuredDb ?? Path.Combine(configuredRoot ?? candidate, "test.db");
            start.Environment["CistaNas__Storage__Provider"] = "local";
            start.Environment["CistaNas__Backup__Enabled"] = "false";
            start.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
            using var child = Process.Start(start) ?? throw new IOException("Could not start stock operator command.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var stdout = child.StandardOutput.ReadToEndAsync(deadline.Token);
            var stderr = child.StandardError.ReadToEndAsync(deadline.Token);
            try
            {
                await child.WaitForExitAsync(deadline.Token);
                return (child.ExitCode, (await stdout) + (await stderr));
            }
            finally { if (!child.HasExited) child.Kill(entireProcessTree: true); }
        }
    }
}
