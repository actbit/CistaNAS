using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8FileDekRecordTests
{
    [Fact]
    public void DedicatedV8RecordSurvivesJsonWithoutAcceptingLegacyOrImplicitFormats()
    {
        var context = NewContext();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        byte[] group = RandomNumberGenerator.GetBytes(32);
        try
        {
            var record = V8FileDekRecords.Wrap(dek, group, context);
            var persisted = JsonSerializer.SerializeToUtf8Bytes(record, JsonSerializerOptions.Web);
            var read = JsonSerializer.Deserialize<V8FileDekRecord>(persisted, JsonSerializerOptions.Web);
            Assert.True(V8FileDekRecords.MatchesForStorage(read, context));
            var recovered = V8FileDekRecords.Unwrap(read, group, context);
            try { Assert.Equal(dek, recovered); }
            finally { CryptographicOperations.ZeroMemory(recovered); }

            Assert.False(V8FileDekRecords.MatchesForStorage(record with { Format = "aes-256-gcm" }, context));
            Assert.False(V8FileDekRecords.MatchesForStorage(record with { Format = "" }, context));
            Assert.False(V8FileDekRecords.MatchesForStorage(record with { EncodedEnvelope = new byte[record.EncodedEnvelope.Length] }, context));
            Assert.False(V8FileDekRecords.MatchesForStorage(record with { EncodedEnvelope = record.EncodedEnvelope[..^1] }, context));
            Assert.False(V8FileDekRecords.MatchesForStorage(null, context));
            Assert.Throws<CryptographicException>(() => V8FileDekRecords.Unwrap(null, group, context));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(group);
        }
    }

    [Fact]
    public void StorageScopeAndAuthenticatedWrapRejectRelabeledContexts()
    {
        var original = NewContext();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        byte[] group = RandomNumberGenerator.GetBytes(32);
        try
        {
            var record = V8FileDekRecords.Wrap(dek, group, original);
            V8FileDekContext[] different =
            [
                original with { DeploymentId = Guid.NewGuid() },
                original with { VolumeId = Guid.NewGuid() },
                original with { FileId = Guid.NewGuid() },
                original with { KeyEpoch = original.KeyEpoch + 1 },
            ];
            foreach (var context in different)
            {
                Assert.False(V8FileDekRecords.MatchesForStorage(record, context));
                var relabeled = record with { DeploymentId = context.DeploymentId, VolumeId = context.VolumeId,
                    FileId = context.FileId, KeyEpoch = context.KeyEpoch };
                Assert.True(V8FileDekRecords.MatchesForStorage(relabeled, context));
                Assert.ThrowsAny<CryptographicException>(() => V8FileDekRecords.Unwrap(relabeled, group, context));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(group);
        }
    }

    private static V8FileDekContext NewContext() => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 2);
}
