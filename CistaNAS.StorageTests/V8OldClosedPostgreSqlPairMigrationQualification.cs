using Amazon.S3;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

// Local-only test: the two old-format source databases and the fresh migration
// target are made by pg_restore in the explicitly disposable native cluster.
// No production recovery or writer admission is granted by this test.
public sealed class OldClosedPostgreSqlQualificationFactAttribute : FactAttribute
{
    public OldClosedPostgreSqlQualificationFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_PG_EXPORT"))
            || string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG"))
            || string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")))
            Skip = "Requires independently restored synthetic old native PostgreSQL pair and disposable cluster.";
    }
}
public sealed class V8OldClosedPostgreSqlPairMigrationQualification
{
    private sealed record Manifest(string V8Digest, string LegacyDigest, string MarkerSha256,
        V8PostgreSqlWriterAdmission.State Claim, V8QuiescedLocalPair.VolumeCut[] Cuts,
        string RecipientId, string RecipientFingerprint, Guid SlotId, Guid VolumeId,
        string GroupKeySha256, string PlainSha256);

    [OldClosedPostgreSqlQualificationFact]
    public async Task IndependentOldClosedPairUpgradesWithoutIssuingWriter()
    {
        string root = Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_PG_EXPORT")!;
        Assert.True(Path.IsPathFullyQualified(root) && File.Exists(Path.Combine(root, "manifest.json")));
        var manifest = Assert.IsType<Manifest>(JsonSerializer.Deserialize<Manifest>(await File.ReadAllTextAsync(Path.Combine(root, "manifest.json"))));
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var ct = cts.Token;
        string connection = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG")!;
        var cs = new NpgsqlConnectionStringBuilder(connection);
        Assert.Equal("127.0.0.1", cs.Host); Assert.Equal("fixture", cs.Username);
        Assert.Equal("backup_src", cs.Database); Assert.False(cs.Pooling);
        Assert.InRange(cs.Port, 49152, 65535);
        string nativeData = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")!;
        Assert.True(Path.IsPathFullyQualified(nativeData));
        await using (var check = new NpgsqlConnection(cs.ConnectionString))
        {
            await check.OpenAsync(ct);
            await using var command = new NpgsqlCommand("SHOW data_directory", check);
            Assert.Equal(Path.GetFullPath(nativeData), await command.ExecuteScalarAsync(ct));
        }
        AppDbContext Open(string name)
        {
            Assert.Contains(name, new[] { "old_pair_retained", "old_pair_upgrade", "old_pair_projection" });
            var options = new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(
                new NpgsqlConnectionStringBuilder(connection) { Database = name }.ConnectionString,
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options;
            return new AppDbContext(options);
        }
        const string old = "20261228220801_V8ExpandedInitialOverlayCandidates";
        const string next = "20270102031001_V8ReceiverSlotPolicyHistory";
        string pair = Path.Combine(root, "closed-pair");
        string dump = Path.Combine(pair, V8QuiescedPostgreSqlPair.DumpFile);
        byte[] originalDump = SHA256.HashData(await File.ReadAllBytesAsync(dump, ct));
        var retainedStorage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory));
        IStorageProvider storage = retainedStorage;
        // Optional second qualification uses a brand-new authenticated immutable
        // S3 bucket and explicit prefix, independently copying the retained
        // ciphertext before any verification. No copied claim is authorized.
        using var s3 = Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_PG_S3_TARGET") == "1"
            ? new AmazonS3Client(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!,
                Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!, new AmazonS3Config
                {
                    RegionEndpoint = Amazon.RegionEndpoint.USEast1,
                    ServiceURL = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED"),
                    ForcePathStyle = true
                }) : null;
        S3StorageProvider? candidateStorage = null;
        byte[]? exactProbe = null;
        const string probeKey = ".v8-writer-admission.probe";
        if (s3 is not null)
        {
            var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);
            Assert.Equal("127.0.0.1", endpoint.Host); Assert.Equal("http", endpoint.Scheme);
            Assert.True(endpoint.Port > 1024 && endpoint.AbsolutePath == "/" && string.IsNullOrEmpty(endpoint.Query));
            Assert.Equal(endpoint.AbsoluteUri.TrimEnd('/'), s3.Config.ServiceURL.TrimEnd('/'));
            Assert.True(Assert.IsType<AmazonS3Config>(s3.Config).ForcePathStyle);
            string bucket = "qa-old-pg-migration-" + Guid.NewGuid().ToString("N");
            string prefix = "verified-upgraded-candidate/" + Guid.NewGuid().ToString("N");
            await s3.PutBucketAsync(bucket, ct);
            candidateStorage = new S3StorageProvider(bucket, "us-east-1", endpoint.AbsoluteUri, prefix, s3,
                new S3ConditionalRequestOptions(), enableImmutableCreate: true, isolatedImmutableFixture: false);
            Assert.Empty(await candidateStorage.ListAsync(null, ct));
            await candidateStorage.QualifyCompatibleV8ImmutableWriterAsync(true, ct);
            foreach (string key in await retainedStorage.ListAsync(null, ct))
            {
                byte[] bytes = Assert.IsType<byte[]>(await retainedStorage.ReadAsync(key, ct));
                using var input = new MemoryStream(bytes, writable:false);
                Assert.True(await candidateStorage.TryCreateImmutableAsync(key, input, ct));
                Assert.Equal(bytes, await candidateStorage.ReadAsync(key, ct));
            }
            exactProbe = Assert.IsType<byte[]>(await candidateStorage.ReadAsync(probeKey, ct));
            Assert.Equal(20, exactProbe.Length);
            Assert.True(exactProbe.AsSpan(0, 4).SequenceEqual("V8P1"u8));
            // The provider deliberately retains one domain-separated probe;
            // require the precise full inventory including that one object.
            Assert.Equal((await retainedStorage.ListAsync(null, ct)).Append(probeKey).Order(StringComparer.Ordinal),
                (await candidateStorage.ListAsync(null, ct)).Order(StringComparer.Ordinal));
            storage = candidateStorage;
            Console.WriteLine("V8_OLD_PG_MIGRATION_EXPLICIT_IMMUTABLE_S3_TARGET_EXACT_COPY");
        }
        await using var disposeCandidate = candidateStorage;
        await using var source = Open("old_pair_retained");
        await using var upgraded = Open("old_pair_upgrade");
        await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(source, upgraded, ct);
        Assert.Equal(new[] { next }, await source.Database.GetPendingMigrationsAsync(ct));
        Assert.Equal(new[] { next }, await upgraded.Database.GetPendingMigrationsAsync(ct));
        Assert.Equal(manifest.LegacyDigest, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(source, ct));
        Assert.Equal(manifest.V8Digest, await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(source, ct));
        Assert.Equal(manifest.V8Digest, await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(upgraded, ct));
        await Assert.ThrowsAsync<InvalidDataException>(() => V8PostgreSqlLogicalCut.ComputeAsync(source, ct));
        Console.WriteLine("V8_OLD_PG_FIXED_PRIOR_SCHEMA_DIGEST_MATCHES_OLD_BINARY_CURRENT_PROFILE_REFUSED");
        await upgraded.GetService<IMigrator>().MigrateAsync(next, ct);
        await Assert.ThrowsAsync<InvalidDataException>(() => V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(upgraded, ct));
        Assert.Empty(await upgraded.Database.GetPendingMigrationsAsync(ct));
        Assert.Empty(await upgraded.Set<V8SlotPolicyHistoryRecord>().AsNoTracking().ToArrayAsync(ct));
        var grants = await upgraded.Set<V8SlotVolume>().AsNoTracking().ToArrayAsync(ct);
        Assert.NotEmpty(grants); Assert.All(grants, g => Assert.Null(g.PolicyGeneration));
        Assert.Contains(grants, g => g.SlotId == manifest.SlotId && g.VolumeId == manifest.VolumeId && !g.IsRevoked);
        Assert.Equal(manifest.LegacyDigest, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(upgraded, ct));
        string newDigest = await V8PostgreSqlLogicalCut.ComputeAsync(upgraded, ct);
        Assert.NotEqual(manifest.V8Digest, newDigest);
        Assert.Equal("0A64D6B2043994257D4C3451CB5505AA54B22CAFC682A082C8B107BF22C4A3CE",newDigest);
        var claim = await upgraded.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
        Assert.Equal(manifest.Claim, new V8PostgreSqlWriterAdmission.State(claim.DeploymentId, claim.StorageIdentitySha256,
            claim.VerifiedOwnerSetSha256, claim.VerifiedCutSha256, claim.WriterId, claim.Revision));
        Assert.Null(claim.WriterId);
        Assert.Null(await V8WriterStorageAdmission.ReadAsync(storage, ct)); // independent pair never inherits a live storage marker
        var inspected = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(upgraded, storage, ct);
        Assert.NotNull(inspected); Assert.False(inspected.Value.Matches);
        Assert.Equal(new V8StoppedControlPlaneVerifier.Report(3, 2, 2, 1),
            await V8StoppedControlPlaneVerifier.VerifyAsync(upgraded, manifest.Cuts, TimeSpan.FromMinutes(1), ct));
        foreach (var cut in manifest.Cuts)
            await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(upgraded, storage, cut.Expected, cut.IndependentlyPinnedOwner, ct);
        var own = Assert.Single(manifest.Cuts.Where(x => x.Expected.VolumeId == manifest.VolumeId));
        var deployment = own.Expected.DeploymentId;
        var owner = own.IndependentlyPinnedOwner;
        var identities = new V8SigningIdentityRegistry(upgraded);
        var receiverCard = Assert.IsType<V8IdentityEnrollment>(await identities.ReadOwnAsync(deployment, manifest.RecipientId, ct)).Card;
        var ownerCard = Assert.IsType<V8IdentityEnrollment>(await identities.ReadOwnAsync(deployment, owner.UserId, ct)).Card;
        Assert.Equal(manifest.RecipientFingerprint, receiverCard.Fingerprint);
        Assert.Equal(owner.Fingerprint, ownerCard.Fingerprint);
        var registry = new V8VolumeSlotRegistry(upgraded);
        var slot = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadOwnAsync(manifest.RecipientId, deployment, manifest.SlotId, ct));
        var envelope = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(
            Assert.IsType<byte[]>(await registry.ReadEnvelopeAsync(deployment, manifest.RecipientId, manifest.SlotId, manifest.VolumeId, 1, ct))));
        var share = new V8SlotGroupKeyScope(deployment, manifest.SlotId, manifest.VolumeId, owner.UserId, 1, 1, V8SlotSignatures.GetPolicyDigest(slot.Policy));
        byte[] group = V8SlotGroupKeyEnvelope.OpenForRecipient("synthetic new receiver slot unlock"u8, share, slot.Policy, slot.PolicySignature,
            new(manifest.RecipientId, manifest.RecipientFingerprint), receiverCard.SigningPublicKey,
            slot.SlotEncryptionPublicKey, envelope.Attachment, envelope.Signature, ownerCard.SigningPublicKey);
        try
        {
            Assert.Equal(manifest.GroupKeySha256, Convert.ToHexString(SHA256.HashData(group)));
            var snap = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(upgraded, storage)
                .ListAsync(deployment, manifest.VolumeId, 1, owner.UserId, null, ct));
            var listing = V8NamespaceProjection.Open(snap, deployment, manifest.VolumeId, 1, owner, ownerCard, group);
            var entry = Assert.Single(listing.Entries.Where(e => e.RelativePath == "pg-stock-actual.bin"));
            var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
            Assert.Equal(2, scope.ContentGeneration);
            var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(upgraded).DescribeNamedOwnForAccountAsync(scope, owner.UserId, ct));
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek,
                group, descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(scope, layout, group, async (request, dst, token) =>
            {
                byte[] bytes = Assert.IsType<byte[]>(await storage.ReadAsync(V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), token));
                bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
            }, ct);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long offset = 0;
            var buffer = new byte[65536];
            while (offset < reader.Length)
            {
                int length = await reader.ReadAsync(offset, buffer.AsMemory(0, (int)Math.Min(buffer.Length, reader.Length - offset)), ct);
                Assert.True(length > 0); hash.AppendData(buffer, 0, length); offset += length;
            }
            Assert.Equal(manifest.PlainSha256, Convert.ToHexString(hash.GetHashAndReset()));
            CryptographicOperations.ZeroMemory(buffer);
        }
        finally { CryptographicOperations.ZeroMemory(group); }
        Assert.Equal(new[] { next }, await source.Database.GetPendingMigrationsAsync(ct));
        Assert.Equal(manifest.LegacyDigest, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(source, ct));
        Assert.Equal(originalDump, SHA256.HashData(await File.ReadAllBytesAsync(dump, ct)));
        if (candidateStorage is not null)
        {
            Assert.Null(await V8WriterStorageAdmission.ReadAsync(candidateStorage, ct));
            Assert.Equal(exactProbe, await candidateStorage.ReadAsync(probeKey, ct));
            Assert.Equal((await retainedStorage.ListAsync(null, ct)).Append(probeKey).Order(StringComparer.Ordinal),
                (await candidateStorage.ListAsync(null, ct)).Order(StringComparer.Ordinal));
            foreach (string key in await retainedStorage.ListAsync(null, ct))
                Assert.Equal(await retainedStorage.ReadAsync(key, ct), await candidateStorage.ReadAsync(key, ct));
        }
        Console.WriteLine($"V8_OLD_PG_INDEPENDENT_UPGRADE VERIFIED_ATTACHMENT_AND_PLAINTEXT {manifest.PlainSha256} NEW_DIGEST={newDigest} COPIED_CLAIM_NOT_AUTHORIZED");
    }
    [OldClosedPostgreSqlQualificationFact]
    public async Task DowngradeOnlyIndependentProjection()
    {
        string connection = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG")!;
        var cs = new NpgsqlConnectionStringBuilder(connection);
        Assert.Equal("127.0.0.1", cs.Host); Assert.Equal("fixture", cs.Username); Assert.Equal("backup_src", cs.Database);
        string data = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")!;
        await using (var check = new NpgsqlConnection(cs.ConnectionString))
        {
            await check.OpenAsync();
            await using var command = new NpgsqlCommand("SHOW data_directory", check);
            Assert.Equal(Path.GetFullPath(data), await command.ExecuteScalarAsync());
        }
        cs.Database = "old_pair_projection";
        await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(cs.ConnectionString,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        await db.GetService<IMigrator>().MigrateAsync("20261228220801_V8ExpandedInitialOverlayCandidates");
        Assert.Equal(new[] { "20270102031001_V8ReceiverSlotPolicyHistory" }, await db.Database.GetPendingMigrationsAsync());
        Console.WriteLine("V8_OLD_PG_INDEPENDENT_PROJECTION_ONLY");
    }
}
