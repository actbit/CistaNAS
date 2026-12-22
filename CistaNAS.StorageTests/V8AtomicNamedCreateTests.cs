using System.Data.Common;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8PostgresNamedCreateFactAttribute : FactAttribute
{
    public V8PostgresNamedCreateFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_NAMED_CREATE_PG")))
            Skip = "Requires an empty isolated CISTANAS_QA_NAMED_CREATE_PG database.";
    }
}

public sealed class V8AtomicNamedCreateTests
{
    [Fact]
    public Task SqliteNamedCreate() => RunAsync(null);

    [V8PostgresNamedCreateFact]
    public Task PostgresNamedCreate() => RunAsync(Environment.GetEnvironmentVariable("CISTANAS_QA_NAMED_CREATE_PG")!);

    private static async Task RunAsync(string? pg)
    {
        var dir = Directory.CreateTempSubdirectory("qa-v8-named-create-");
        byte[] group = RandomNumberGenerator.GetBytes(32), key = RandomNumberGenerator.GetBytes(32);
        byte[] phrase = "isolated fixture atomic named create"u8.ToArray();
        try
        {
            var builder = new DbContextOptionsBuilder<AppDbContext>();
            if (pg is null)
                builder.UseSqlite($"Data Source={Path.Combine(dir.FullName, "fixture.db")};Pooling=False",
                    x => x.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            else
                builder.UseNpgsql(pg, x => x.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
            await using var db = new AppDbContext(builder.Options);
            if (pg is not null)
            {
                // Do not migrate anything other than our freshly provisioned empty database.
                await db.Database.OpenConnectionAsync();
                using var cmd = db.Database.GetDbConnection().CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname = current_schema()";
                Assert.Equal(0L, (long)(await cmd.ExecuteScalarAsync())!);
            }
            await db.Database.MigrateAsync();
            const string owner = "synthetic-owner";
            var deployment = Guid.NewGuid();
            var volume = Guid.NewGuid();
            var separateVolume = Guid.NewGuid();
            db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            var bootstrap = new V8VolumeBootstrap(db);
            Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateAsync(deployment, owner, volume, wrap));
            Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateAsync(deployment, owner, separateVolume, wrap));
            byte[] salt = V8CommunicationIdentity.CreateSalt();
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, salt, 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db)
                .RegisterOwnAsync(deployment, owner, enrollment, default));
            string expectedName = "資料.txt";
            byte[] body = RandomNumberGenerator.GetBytes(209);
            byte[] hash = SHA256.HashData(body);
            var store = new V8FileDescriptorStore(db);
            var objects = new LocalStorageProvider(Path.Combine(dir.FullName, "objects"), enableImmutableCreate: true);
            var staging = new V8AdmittedObjectStaging(new(db), store, objects);

            V8AdmissionPlan Plan(string name, Guid? parent)
            {
                var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                var save = Guid.NewGuid();
                byte[] metadata = [8, 6, 3];
                var proof = V8CommunicationIdentity.SignFileProof(phrase, salt, 1, deployment, pin, new(file, 1), metadata);
                var named = V8NamespaceRecords.Seal(name, group,
                    new(deployment, volume, Guid.NewGuid(), parent, file.FileId, 1, 1, 1, save), pin, phrase, salt, 1);
                return new(file, save, 0, [body.Length], metadata, V8FileDekRecords.Wrap(key, group, file), proof, named);
            }
            V8StagedObjectManifest Manifest(V8AdmissionPlan p) => new(p.SaveId, [new(0, body.Length, hash)]);
            Task<V8StagedSaveResult> Publish(V8AdmissionPlan p) => staging.PublishAsync(p, owner, Manifest(p));
            async Task StageAsync(V8AdmissionPlan p)
            {
                Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(p, owner));
                Assert.Equal(V8AdmissionResult.Bound,
                    await staging.StageOrdinalAsync(new(p.Scope, p.SaveId, 0, body.Length, hash), owner, body));
            }

            var foreignParent = Guid.NewGuid();
            var expectedForeign = V8NamespaceRecords.Seal("other", group,
                new(deployment, separateVolume, foreignParent, null, null, 1, 1, 0, Guid.NewGuid()), pin, phrase, salt, 1);
            db.Set<V8NamespaceNodeRecord>().Add(new()
            {
                DeploymentId = deployment, VolumeId = separateVolume, NodeId = foreignParent,
                ParentCollisionKey = Guid.Empty, KeyEpoch = 1, NodeRevision = 1,
                NameLookupToken = expectedForeign.NameLookupToken, EncryptedName = V8AtomicNamedCreate.Pack(expectedForeign),
                OwnerNameSignature = expectedForeign.Signature,
            });
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
            Assert.Equal(V8AdmissionResult.Conflict, await staging.BeginAsync(Plan(expectedName, Guid.NewGuid()), owner));
            Assert.Equal(V8AdmissionResult.Conflict, await staging.BeginAsync(Plan(expectedName, foreignParent), owner));
            var first = Plan(expectedName, null);
            var collision = Plan("資料.TXT", null);
            await StageAsync(first);
            await StageAsync(collision);
            if (pg is null)
                await db.Database.ExecuteSqlRawAsync("""
                    CREATE TRIGGER "QaRejectNamedReceipt" BEFORE INSERT ON "V8SaveOperationReceipts"
                    BEGIN SELECT RAISE(ABORT, 'synthetic receipt failure'); END;
                    """);
            else
                await db.Database.ExecuteSqlRawAsync("""
                    CREATE FUNCTION qa_reject_named_receipt() RETURNS trigger LANGUAGE plpgsql AS
                    $$ BEGIN RAISE EXCEPTION 'synthetic receipt failure'; END; $$;
                    CREATE TRIGGER "QaRejectNamedReceipt" BEFORE INSERT ON "V8SaveOperationReceipts"
                    FOR EACH ROW EXECUTE FUNCTION qa_reject_named_receipt();
                    """);
            await Assert.ThrowsAnyAsync<DbException>(async () => { await Publish(first); });
            Assert.Empty(await db.Set<V8FileDescriptorRecord>().AsNoTracking().ToListAsync());
            Assert.Empty(await db.Set<V8SaveOperationReceipt>().AsNoTracking().ToListAsync());
            Assert.False(await db.Set<V8NamespaceNodeRecord>().AnyAsync(n => n.VolumeId == volume));
            if (pg is null)
                await db.Database.ExecuteSqlRawAsync("""DROP TRIGGER "QaRejectNamedReceipt" """);
            else
                await db.Database.ExecuteSqlRawAsync("""DROP TRIGGER "QaRejectNamedReceipt" ON "V8SaveOperationReceipts" """);
            Assert.Equal(V8DescriptorWriteResult.Written, (await Publish(first)).Status);
            Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, (await Publish(first)).Status);
            Assert.Equal(V8DescriptorWriteResult.Conflict, (await Publish(collision)).Status);
            await using var reopened = new AppDbContext(builder.Options);
            var row = await reopened.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(n => n.VolumeId == volume);
            var record = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8AtomicNamedCreate.Unpack(row, owner));
            Assert.Equal(first.NamespaceRecord!.Mutation, record.Mutation);
            Assert.Equal(expectedName, V8NamespaceRecords.Open(first.NamespaceRecord.Mutation, pin, enrollment.Card, record, group));
            var receipt = await reopened.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync();
            Assert.Equal(first.SaveId, receipt.SaveId);
            var saved = await new V8EncryptedObjectStaging(new(reopened), objects).ReadOwnAsync(first.Scope, owner, 1);
            Assert.NotNull(saved);
            Assert.True(saved.Descriptor.HasAtomicOwnerProof);
            Assert.Equal(V8AtomicNamedCreate.Digest(record), saved.Descriptor.Manifest!.NamedCreateSha256);
            Assert.Equal(hash, SHA256.HashData(Assert.Single(saved.Chunks)));
            var oldDigest = V8AtomicNamedCreate.Digest(record);
            var nextId = Guid.NewGuid();
            byte[] nextBytes = RandomNumberGenerator.GetBytes(151);
            byte[] nextHash = SHA256.HashData(nextBytes);
            byte[] nextMetadata = [5, 4, 3, 2, 1];
            var nextProof = V8CommunicationIdentity.SignFileProof(phrase, salt, 1, deployment, pin,
                new(first.Scope, 2), nextMetadata);
            var overwrite = new V8AdmissionPlan(first.Scope, nextId, 1, [nextBytes.Length], nextMetadata, first.Dek, nextProof);
            var nextManifest = new V8StagedObjectManifest(nextId, [new(0, nextBytes.Length, nextHash)]);
            Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(overwrite, owner));
            Assert.Equal(V8AdmissionResult.Bound,
                await staging.StageOrdinalAsync(new(overwrite.Scope, nextId, 0, nextBytes.Length, nextHash), owner, nextBytes));
            Assert.Equal(V8DescriptorWriteResult.Invalid, (await staging.PublishAsync(overwrite, owner,
                nextManifest with { NamedCreateSha256 = oldDigest, InitialNameSaveId = first.SaveId, InitialNameGeneration = 1 })).Status);
            Assert.Equal(V8DescriptorWriteResult.Written, (await staging.PublishAsync(overwrite, owner, nextManifest)).Status);
            Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, (await staging.PublishAsync(overwrite, owner, nextManifest)).Status);
            Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, (await Publish(first)).Status);

            await using var after = new AppDbContext(builder.Options);
            var final = Assert.IsType<V8StagedEncryptedFile>(
                await new V8EncryptedObjectStaging(new(after), objects).ReadOwnAsync(first.Scope, owner, 2));
            Assert.True(final.Descriptor.HasAtomicOwnerProof);
            Assert.Equal(nextHash, SHA256.HashData(Assert.Single(final.Chunks)));
            Assert.Equal(first.SaveId, final.Descriptor.Manifest!.InitialNameSaveId);
            Assert.Equal(1L, final.Descriptor.Manifest.InitialNameGeneration);
            Assert.Equal(oldDigest, final.Descriptor.Manifest.NamedCreateSha256);
            var persisted = await after.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync();
            Assert.Equal(first.SaveId, persisted.InitialNameSaveId);
            Assert.Equal(1L, persisted.InitialNameGeneration);
            Assert.Equal(oldDigest, persisted.InitialNameSha256);
            var finalReceipt = await after.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(x => x.SaveId == nextId);
            persisted.InitialNameSaveId = null;
            persisted.InitialNameGeneration = null;
            persisted.InitialNameSha256 = null;
            Assert.Null(V8CommittedDescriptorValidation.Validate(first.Scope, owner, 2, persisted, nextId,
                finalReceipt.IntentSha256));

            // An independently replaced/lost name row may not be mistaken for an unnamed file.
            await after.Set<V8NamespaceNodeRecord>().Where(n => n.VolumeId == volume).ExecuteDeleteAsync();
            var remaining = await after.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync();
            Assert.True(V8InitialNameLineage.TryRead(remaining, out var missingNameEvidence));
            Assert.NotNull(missingNameEvidence);
            Assert.Equal(first.SaveId, missingNameEvidence.SaveId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(group);
            dir.Delete(recursive: true);
        }
    }
}
