using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Tests;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class LegacyPasswordRotationGuardTests
{
    [Fact]
    public async Task ActualLegacyServerRefusesUnsafeChangeAndAccountOnlyE2eeStillWorks()
    {
        string? program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL");
        if (program is null) return; // dedicated CI marker requires the actual program
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        const string owner = "legacy-guard-fixture", old = "Legacy-fixture9!", volume = "legacy-guard-volume";
        const string other = "legacy-account-only", otherOld = "Account-only9!", otherNew = "Account-new9!";
        const string e2ee = "legacy-personal-e2ee", separate = "Separate-volume9!";
        var fixture = TestHelper.BuildTestServices(applySqliteMigrations: true);
        byte[] original = new byte[4133]; new Random(994).NextBytes(original);
        byte[] key = E2eeCrypto.GenerateMasterKey();
        byte[]? before = null;
        try
        {
            await using (var provider = (ServiceProvider)fixture.sp)
            {
                using var scope = provider.CreateScope();
                var accounts = scope.ServiceProvider.GetRequiredService<AccountService>();
                var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                await accounts.CreateUserAsync(owner, old);
                await accounts.CreateUserAsync(other, otherOld);
                var volumes = provider.GetRequiredService<VolumeService>();
                var files = scope.ServiceProvider.GetRequiredService<FileService>();
                var storage = provider.GetRequiredService<IStorageProvider>();
                await volumes.CreateAsync(volume, owner, old, encrypted: true);
                using (var input = new MemoryStream(original, writable: false))
                    await files.UploadAsync(volume, "fixture.bin", input, input.Length);
                await volumes.LockAsync(volume, owner);
                before = Assert.IsType<byte[]>(await storage.ReadAsync(volume + "/volume.json"));
                byte[] salt = RandomNumberGenerator.GetBytes(16);
                byte[] kek = E2eeCrypto.DeriveKek(other, separate, salt, 1000);
                try
                {
                    var (nonce, ciphertext, tag) = E2eeCrypto.WrapMasterKey(key, kek);
                    await volumes.CreateE2eeAsync(e2ee, other, new VolumeHeader.UserWrappedKey
                    {
                        WrapType = "password",
                        Kdf = new() { Algorithm = "pbkdf2-sha256", Iterations = 1000, Salt = salt },
                        WrappedMasterKey = new() { Algorithm = "aes-256-gcm", Nonce = nonce, Ciphertext = ciphertext, Tag = tag }
                    });
                }
                finally { CryptographicOperations.ZeroMemory(kek); }
                byte[] originalE2ee = Assert.IsType<byte[]>(await storage.ReadAsync(e2ee + "/volume.json"));
                Assert.True(await accounts.ChangePasswordAsync(other, otherOld, otherNew));
                var otherUser = Assert.IsType<ApplicationUser>(await users.FindByNameAsync(other));
                Assert.True(await users.CheckPasswordAsync(otherUser, otherNew));
                Assert.False(await users.CheckPasswordAsync(otherUser, otherOld));
                Assert.Equal(originalE2ee, await storage.ReadAsync(e2ee + "/volume.json"));
                var header = await volumes.GetVolumeHeaderAsync(e2ee);
                byte[]? unwrapped = header.UnwrapMasterKey(other, separate);
                try { Assert.Equal(key, unwrapped); }
                finally { if (unwrapped is not null) CryptographicOperations.ZeroMemory(unwrapped); }
                Console.WriteLine("CANONICAL_WRAP_LEGACY_ACCOUNT_ONLY_E2EE_UNCHANGED");
            }
            await CanonicalStockRuntimeFixture.ExerciseAsync(program, fixture.dataRoot, owner, old, volume, original, legacyGuardOnly: true);
            var local = new LocalStorageProvider(fixture.dataRoot);
            Assert.Equal(before, await local.ReadAsync(volume + "/volume.json"));
            Console.WriteLine("CANONICAL_WRAP_LEGACY_SERVER_HEADER_UNCHANGED");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            Directory.Delete(fixture.dataRoot, true);
        }
    }
}
