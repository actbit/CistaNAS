using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8StandardLocalBindingGateTests
{
    [Theory]
    [InlineData("unbound")]
    [InlineData("closed")]
    [InlineData("active")]
    [InlineData("missing-legacy")]
    [InlineData("missing-v8")]
    [InlineData("missing-db")]
    [InlineData("foreign-marker")]
    [InlineData("misrouted")]
    public async Task StandardBindingNeverTreatsAmbiguousPairAsAdmitted(string scenario)
    {
        var root = Directory.CreateTempSubdirectory("qa-v8-standard-binding-");
        try
        {
            var config = new CistaNasOptions { DataRoot = Path.Combine(root.FullName, "legacy") };
            var layout = V8StandardLocalStorageLayout.Resolve(config);
            var legacy = new LocalStorageProvider(layout.LegacyRoot, enableImmutableCreate: true);
            var objects = new LocalStorageProvider(layout.V8Root, enableImmutableCreate: true);
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                new SqliteConnectionStringBuilder { DataSource = layout.DatabasePath, Pooling = false }.ToString(),
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            await using var db = new AppDbContext(options);
            await db.Database.MigrateAsync();

            // Existing V7-like bytes are not modified by a V8 inspection.
            byte[] old = [1, 2, 3, 4];
            using (var data = new MemoryStream(old, writable: false))
                await legacy.WriteAtomicAsync("v7/fixture", data);
            byte[] retained = [5, 6, 7];
            using (var data = new MemoryStream(retained, writable: false))
                await objects.WriteAtomicAsync("v8/fixture", data);
            if (scenario != "unbound")
            {
                var row = new V8LocalWriterAdmissionRecord
                {
                    DeploymentId = Guid.NewGuid(), Revision = Guid.NewGuid(),
                    StorageIdentitySha256 = V8StandardLocalBindingGate.LocationDigest(layout, legacy, objects, db),
                    VerifiedOwnerSetSha256 = new string('A', 64), VerifiedCutSha256 = new string('B', 64),
                    WriterId = scenario == "active" ? Guid.NewGuid() : null,
                };
                byte[] marker = V8StandardLocalBindingGate.Encode(row);
                if (scenario != "missing-db")
                {
                    db.Set<V8LocalWriterAdmissionRecord>().Add(row);
                    await db.SaveChangesAsync();
                }
                if (scenario != "missing-legacy")
                    Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(legacy, null, marker, default));
                if (scenario != "missing-v8")
                    Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(objects, null,
                        scenario == "foreign-marker" ? new byte[] { 42 } : marker, default));
            }
            var beforeRows = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync();
            byte[]? beforeOld = await V8WriterStorageAdmission.ReadAsync(legacy, default);
            byte[]? beforeNew = await V8WriterStorageAdmission.ReadAsync(objects, default);
            // Existing ordinary startup must still reject either of its own
            // durable guards; the new sibling object root cannot weaken it.
            if (beforeOld is not null)
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(legacy, default));
            if (beforeRows.Length != 0)
                Assert.Throws<InvalidOperationException>(() => V8LocalWriterAdmission.RefuseOrdinaryDatabaseClaim(config));
            if (scenario is "unbound" or "closed")
            {
                var state = await V8StandardLocalBindingGate.InspectAsync(layout, legacy, objects, db);
                Assert.Equal(scenario == "unbound" ? V8StandardLocalBindingGate.Observation.UnboundRequiresFreshProof
                    : V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification, state);
            }
            else
            {
                var wrongObjects = scenario == "misrouted"
                    ? new LocalStorageProvider(Path.Combine(root.FullName, "wrong-root"), true) : objects;
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    V8StandardLocalBindingGate.InspectAsync(layout, legacy, wrongObjects, db));
            }
            var afterRows = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync();
            Assert.Equal(beforeRows.Select(r => (r.DeploymentId, r.Revision, r.WriterId, r.StorageIdentitySha256, r.VerifiedCutSha256)),
                afterRows.Select(r => (r.DeploymentId, r.Revision, r.WriterId, r.StorageIdentitySha256, r.VerifiedCutSha256)));
            Assert.Equal(beforeOld, await V8WriterStorageAdmission.ReadAsync(legacy, default));
            Assert.Equal(beforeNew, await V8WriterStorageAdmission.ReadAsync(objects, default));
            Assert.Equal(old, await legacy.ReadAsync("v7/fixture"));
            Assert.Equal(retained, await objects.ReadAsync("v8/fixture"));
        }
        finally { root.Delete(recursive: true); }
    }
}
