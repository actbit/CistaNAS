using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Configuration;

// Private isolated one-time recovery proof, not a normal startup option or a live backup policy.
internal static class V8PrivateRecoveryProof
{
    internal sealed record Expected(Guid DeploymentId, Guid VolumeId, long Revision, string BootId,
        string OwnerId,string OwnerFingerprint);
    internal sealed record Seal(string BootId,Guid DeploymentId,Guid VolumeId,long Revision,string InitialSqliteSha256);
    internal const string SealFile=".verified-initial-recovery-fixture.json";

    internal static async Task CheckBeforeFirstStartAsync(string root, Guid deployment, string? expectedBootId, string? expectedPath)
    {
        try
        {
            if (expectedBootId is null || expectedPath is null || !Guid.TryParse(expectedBootId,out _))
                throw new InvalidDataException();
            var expected=JsonSerializer.Deserialize<Expected>(await File.ReadAllTextAsync(expectedPath))!;
            var seal=JsonSerializer.Deserialize<Seal>(await File.ReadAllTextAsync(Path.Combine(root,SealFile)))!;
            if (expected.DeploymentId!=deployment || expected.BootId!=expectedBootId || seal.BootId!=expected.BootId
                || seal.DeploymentId!=expected.DeploymentId || seal.VolumeId!=expected.VolumeId || seal.Revision!=expected.Revision)
                throw new InvalidDataException();
            string dbPath=Path.Combine(root,V8QuiescedLocalPair.DatabaseFile);
            if (!string.Equals(await FileHash(dbPath),seal.InitialSqliteSha256,StringComparison.Ordinal))
                throw new InvalidDataException();
            var options=new DbContextOptionsBuilder<AppDbContext>().UseSqlite(new SqliteConnectionStringBuilder
                { DataSource=dbPath,Mode=SqliteOpenMode.ReadOnly,Pooling=false }.ToString()).Options;
            await using var db=new AppDbContext(options);
            await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db,
                new LocalStorageProvider(Path.Combine(root,V8QuiescedLocalPair.ObjectsDirectory)),
                new(expected.DeploymentId,expected.VolumeId,1,expected.Revision),
                new(expected.OwnerId,expected.OwnerFingerprint));
            Console.WriteLine("QA_RECOVERY_BEFORE_LISTEN_EXACT_RESTORED_PAIR_AND_BOOT_ID_VERIFIED");
        }
        catch(Exception e) when(e is IOException or InvalidDataException or ArgumentException or InvalidOperationException or JsonException or CryptographicException)
        { throw new InvalidOperationException("QA_RECOVERY_BOOT_REFUSED"); }
    }

    internal static async Task<string> FileHash(string path)
    {
        await using var fs=File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(fs));
    }
}
