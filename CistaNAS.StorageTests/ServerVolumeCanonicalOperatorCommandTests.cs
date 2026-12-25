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
        byte[] original = new byte[1024 * 1024 + 37];
        new Random(105).NextBytes(original);
        try
        {
            await using (var provider = (ServiceProvider)source.sp)
            {
                using var scope = provider.CreateScope();
                var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                Assert.True((await users.CreateAsync(new ApplicationUser { UserName = user }, password)).Succeeded);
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
            Console.WriteLine("CANONICAL_WRAP_ACTUAL_PROGRAM_CANDIDATE STOP_REQUIRED VERIFY IMPORT OLD_SOURCE_UNCHANGED FULL_SHA ORDINARY_REFUSED ALIASED_ROOT_DB_REFUSED");
        }
        finally
        {
            Directory.Delete(candidate, true);
            Directory.Delete(root, true);
        }

        async Task<(int ExitCode, string Text)> RunAsync(string? command, bool confirmed,
            string? configuredRoot = null, string? configuredDb = null)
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
                start.ArgumentList.Add("--canonical-wrap-prior-storage-root=" + root);
                start.ArgumentList.Add("--canonical-wrap-prior-connection=Data Source=" + Path.Combine(root, "test.db"));
            }
            start.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
            start.Environment["CistaNas__Network__SchemeMode"] = "http";
            start.Environment["CistaNas__DataRoot"] = configuredRoot ?? candidate;
            start.Environment["CistaNas__Database__Provider"] = "sqlite";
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
