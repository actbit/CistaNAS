using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8PostgreSqlPairCapture(V8PairedSnapshotReport Verified, string DumpSha256);
internal sealed record V8PostgreSqlMultiPairCapture(V8QuiescedLocalPair.VolumeReport[] Verified, string DumpSha256);
internal sealed record V8MixedPairSource(AppDbContext StoppedDatabase, IStorageProvider LegacyObjects,
    V8PairVerificationBudget Budget);

/// <summary>
/// Offline staging for an official PostgreSQL custom dump and its same-cut signed V8
/// object snapshot. The trusted caller must already have stopped every writer and owns
/// the private paths, staged input dump, storage and disposable restore context. This
/// helper never invokes a process, selects a connection, treats the receipt as trust
/// input, or activates a restore. It does not establish quiescence. Legacy data is included only with an explicit mixed source and exact independent verification.
/// </summary>
internal static class V8QuiescedPostgreSqlPair
{
    private const long MaxDumpBytes = 256L * 1024 * 1024;
    internal const string DumpFile = "database.dump";

    internal static async Task<V8PostgreSqlPairCapture> CaptureAsync(
        Stream officialCustomDump, IStorageProvider quiescedSource, string newPairDirectory,
        Func<Stream, CancellationToken, Task<AppDbContext>> restoreExactDumpIntoDisposablePostgreSql,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default, V8PairVerificationBudget? budget = null)
    {
        var capture = await CaptureManyAsync(officialCustomDump, quiescedSource, newPairDirectory,
            restoreExactDumpIntoDisposablePostgreSql, [new(expected, independentlyPinnedOwner)], ct, budget);
        return new(capture.Verified[0].Report, capture.DumpSha256);
    }

    internal static async Task<V8PostgreSqlMultiPairCapture> CaptureManyAsync(
        Stream officialCustomDump, IStorageProvider quiescedSource, string newPairDirectory,
        Func<Stream, CancellationToken, Task<AppDbContext>> restoreExactDumpIntoDisposablePostgreSql,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> expected, CancellationToken ct = default, V8PairVerificationBudget? budget = null,
        V8MixedPairSource? mixed = null, bool includeRetainedDeltaHistory = false)
    {
        ArgumentNullException.ThrowIfNull(officialCustomDump);
        ArgumentNullException.ThrowIfNull(quiescedSource);
        ArgumentNullException.ThrowIfNull(restoreExactDumpIntoDisposablePostgreSql);
        var cuts = V8QuiescedLocalPair.FreezeCuts(expected);
        if (!officialCustomDump.CanRead || !officialCustomDump.CanSeek || officialCustomDump.Position != 0
            || officialCustomDump.Length is < 5 or > MaxDumpBytes)
            throw new ArgumentException("Provide a bounded complete custom PostgreSQL dump.", nameof(officialCustomDump));

        string pair = Path.TrimEndingDirectorySeparator(Path.GetFullPath(newPairDirectory));
        string parent = Path.GetDirectoryName(pair) ?? throw new ArgumentException("Specify a new pair directory.");
        if (!Directory.Exists(parent) || File.Exists(pair) || Directory.Exists(pair))
            throw new ArgumentException("An existing private parent and an absent pair directory are required.");
        ct.ThrowIfCancellationRequested();

        // Bounded known format marker only; the supported PostgreSQL restore program
        // must itself validate the custom archive in the trusted caller callback.
        byte[] header = new byte[5];
        await officialCustomDump.ReadExactlyAsync(header, ct);
        if (!header.AsSpan().SequenceEqual("PGDMP"u8))
            throw new InvalidDataException("The input is not a custom PostgreSQL archive.");
        officialCustomDump.Position = 0;
        long length = officialCustomDump.Length;
        if (length is < 5 or > MaxDumpBytes)
            throw new InvalidDataException("The PostgreSQL archive size changed.");

        string stage = Path.Combine(parent, ".v8-pg-pair-tmp-" + Guid.NewGuid().ToString("N"));
        // Windows requires a caller-owned private ACL on the parent.
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(stage);
        else Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            string dump = Path.Combine(stage, DumpFile);
            await using (var destination = new FileStream(dump, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                             64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                byte[] buffer = new byte[64 * 1024];
                for (long remaining = length; remaining > 0;)
                {
                    int count = (int)Math.Min(buffer.Length, remaining);
                    await officialCustomDump.ReadExactlyAsync(buffer.AsMemory(0, count), ct);
                    await destination.WriteAsync(buffer.AsMemory(0, count), ct);
                    remaining -= count;
                }
                if (await officialCustomDump.ReadAsync(buffer.AsMemory(0, 1), ct) != 0)
                    throw new InvalidDataException("The PostgreSQL archive size changed while staging.");
                await destination.FlushAsync(ct);
                destination.Flush(flushToDisk: true);
            }

            string digest;
            V8QuiescedLocalPair.VolumeReport[] verified;
            V8MixedLegacyCutVerifier.Cut? legacyCut = null;
            string? v8Logical = null;
            if (mixed is not null)
            {
                new V8MixedLegacyStorageSet(mixed.LegacyObjects, null, mixed.Budget).ValidateLive(quiescedSource);
                legacyCut = await V8MixedLegacyCutVerifier.ComputeAsync(mixed.StoppedDatabase, mixed.LegacyObjects, true, mixed.Budget, ct);
                v8Logical = await V8PostgreSqlLogicalCut.ComputeAsync(mixed.StoppedDatabase, ct);
            }
            // The callback receives precisely the staged bytes, not the original path
            // or an independently provided database. Input is read-only, bounded and private.
            await using (var exact = new FileStream(dump, FileMode.Open, FileAccess.Read, FileShare.Read,
                             64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                digest = Convert.ToHexString(await SHA256.HashDataAsync(exact, ct));
                exact.Position = 0;
                await using var db = await restoreExactDumpIntoDisposablePostgreSql(exact, ct);
                if (exact.Position != length || !db.Database.IsNpgsql())
                    throw new InvalidDataException("A complete isolated PostgreSQL restoration is required.");

                var objects = new LocalStorageProvider(Path.Combine(stage, V8QuiescedLocalPair.ObjectsDirectory),
                    enableImmutableCreate: true);
                verified = await V8QuiescedLocalPair.CopyVerifiedVolumeSetAsync(
                    db, quiescedSource, objects, cuts, ct, budget);
                if (includeRetainedDeltaHistory)
                {
                    var history = new LocalStorageProvider(Path.Combine(stage, V8RetainedDeltaHistorySupplement.ObjectsDirectory),
                        enableImmutableCreate: true);
                    var historyReport = await V8RetainedDeltaHistorySupplement.CopyAsync(db, quiescedSource, objects,
                        history, cuts, verified, budget ?? V8PairVerificationBudget.Default, ct);
                    await File.WriteAllTextAsync(Path.Combine(stage, V8RetainedDeltaHistorySupplement.ReceiptFile),
                        JsonSerializer.Serialize(historyReport), ct);
                }
                if (mixed is not null)
                {
                    await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(mixed.StoppedDatabase, db, ct);
                    var copied = await V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(mixed.LegacyObjects,
                        Path.Combine(stage, "legacy-objects"), mixed.Budget, ct);
                    var retained = await V8MixedLegacyCutVerifier.ComputeAsync(db,
                        new LocalStorageProvider(Path.Combine(stage, "legacy-objects")), true, mixed.Budget, ct);
                    if (legacyCut != retained || copied.Sha256 != retained.ObjectsSha256
                        || v8Logical != await V8PostgreSqlLogicalCut.ComputeAsync(db, ct)
                        || legacyCut != await V8MixedLegacyCutVerifier.ComputeAsync(mixed.StoppedDatabase, mixed.LegacyObjects, true, mixed.Budget, ct)
                        || v8Logical != await V8PostgreSqlLogicalCut.ComputeAsync(mixed.StoppedDatabase, ct))
                        throw new InvalidDataException("The restored mixed V7/V8 cut changed or differs.");
                }
            }

            string informational;
            if (mixed is not null) informational = JsonSerializer.Serialize(new { format = "isolated-v8-postgresql-mixed-pair-v1",
                DumpSha256 = digest, legacy = legacyCut, v8Logical, volumes = verified.Select(r => new { r.Expected.DeploymentId,
                    r.Expected.VolumeId, r.Expected.KeyEpoch, r.Expected.CatalogRevision, r.Report.Files, r.Report.Objects,
                    r.Report.CiphertextBytes, r.Report.ReferencedCiphertextSetSha256 }).ToArray() });
            else if (cuts.Length == 1)
            {
                var expectedCut = cuts[0].Expected;
                var report = verified[0].Report;
                informational = JsonSerializer.Serialize(new { format = "isolated-v8-postgresql-pair-v1",
                    expectedCut.DeploymentId, expectedCut.VolumeId, expectedCut.KeyEpoch, expectedCut.CatalogRevision,
                    DumpSha256 = digest, report.Files, report.Objects, report.CiphertextBytes });
            }
            else informational = JsonSerializer.Serialize(new { format = "isolated-v8-postgresql-multi-pair-v1",
                DumpSha256 = digest, volumes = verified.Select(r => new { r.Expected.DeploymentId,
                    r.Expected.VolumeId, r.Expected.KeyEpoch, r.Expected.CatalogRevision, r.Report.Files,
                    r.Report.Objects, r.Report.CiphertextBytes, r.Report.ReferencedCiphertextSetSha256 }).ToArray() });
            await File.WriteAllTextAsync(Path.Combine(stage, V8QuiescedLocalPair.ReceiptFile), informational, ct);
            ct.ThrowIfCancellationRequested();
            Directory.Move(stage, pair); // visibility, not a power-loss guarantee
            return new(verified, digest);
        }
        finally
        {
            if (Directory.Exists(stage))
            {
                try { Directory.Delete(stage, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}
