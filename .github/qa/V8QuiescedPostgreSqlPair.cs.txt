using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8PostgreSqlPairCapture(V8PairedSnapshotReport Verified, string DumpSha256);

/// <summary>
/// Offline staging for an official PostgreSQL custom dump and its same-cut signed V8
/// object snapshot. The trusted caller must already have stopped every writer and owns
/// the private paths, staged input dump, storage and disposable restore context. This
/// helper never invokes a process, selects a connection, treats the receipt as trust
/// input, or activates a restore. It does not establish quiescence or cover legacy data.
/// </summary>
internal static class V8QuiescedPostgreSqlPair
{
    private const long MaxDumpBytes = 256L * 1024 * 1024;
    internal const string DumpFile = "database.dump";

    internal static async Task<V8PostgreSqlPairCapture> CaptureAsync(
        Stream officialCustomDump, IStorageProvider quiescedSource, string newPairDirectory,
        Func<Stream, CancellationToken, Task<AppDbContext>> restoreExactDumpIntoDisposablePostgreSql,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(officialCustomDump);
        ArgumentNullException.ThrowIfNull(quiescedSource);
        ArgumentNullException.ThrowIfNull(restoreExactDumpIntoDisposablePostgreSql);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(independentlyPinnedOwner);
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
            V8PairedSnapshotReport verified;
            // The callback receives precisely the staged bytes, not the original path
            // or an independently provided database. Input is read-only, bounded and private.
            await using (var exact = new FileStream(dump, FileMode.Open, FileAccess.Read, FileShare.Read,
                             64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                digest = Convert.ToHexString(await SHA256.HashDataAsync(exact, ct));
                exact.Position = 0;
                await using var db = await restoreExactDumpIntoDisposablePostgreSql(exact, ct);
                if (exact.Position != length || !db.Database.IsNpgsql()
                    || await db.V8VolumeAuthorities.AsNoTracking().Take(2).CountAsync(ct) != 1)
                    throw new InvalidDataException("A complete isolated single-volume PostgreSQL restoration is required.");

                var objects = new LocalStorageProvider(Path.Combine(stage, V8QuiescedLocalPair.ObjectsDirectory),
                    enableImmutableCreate: true);
                verified = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                    db, quiescedSource, objects, expected, independentlyPinnedOwner, ct);
                if (verified != await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    db, objects, expected, independentlyPinnedOwner, ct))
                    throw new InvalidDataException("The staged PostgreSQL pair does not match the exact signed snapshot.");
            }

            await File.WriteAllTextAsync(Path.Combine(stage, V8QuiescedLocalPair.ReceiptFile),
                JsonSerializer.Serialize(new { format = "isolated-v8-postgresql-pair-v1", expected.DeploymentId,
                    expected.VolumeId, expected.KeyEpoch, expected.CatalogRevision, DumpSha256 = digest,
                    verified.Files, verified.Objects, verified.CiphertextBytes }), ct);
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
