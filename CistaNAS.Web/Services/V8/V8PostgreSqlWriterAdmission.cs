using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Stopped, independently verified PostgreSQL/provider writer admission.
/// This is an internal qualification primitive, not an ordinary Program activation.
/// The caller establishes external stop and retention; partial claims are never reset.</summary>
internal static partial class V8PostgreSqlWriterAdmission
{
    private const string Version = "v8-postgresql-writer-v1";
    internal sealed record State(Guid DeploymentId, string StorageIdentitySha256, string VerifiedOwnerSetSha256,
        string VerifiedCutSha256, Guid? WriterId, Guid Revision);
    internal sealed record Claim(State Active, V8SequentialWriterDrain Drain);
    private sealed record DbIdentity(string Name, string Oid);
    private sealed record Cut(string Owners, string Digest, long CiphertextBytes);
    private sealed record DetailedCut(Cut Cut, string Logical, V8QuiescedLocalPair.VolumeReport[] Reports,
        V8MixedLegacyCutVerifier.Cut? Legacy);

    internal static async Task PrepareStoppedAsync(AppDbContext retainedDb, IStorageProvider retained,
        AppDbContext candidateDb, IStorageProvider candidate, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts,
        bool allWritersStoppedAndSourceRetained, V8PairVerificationBudget budget, CancellationToken ct = default,
        bool explicitlyQualifyCompatibleS3 = false, bool requireSignedVolumeCreationProofs = false,
        V8MixedLegacyStorageSet? mixed = null)
    {
        if (mixed is not null && !requireSignedVolumeCreationProofs)
            throw new InvalidDataException("Mixed admission requires strict signed volume proofs.");
        if (!allWritersStoppedAndSourceRetained) throw new InvalidOperationException("External stop and retained independent pair required.");
        var cuts = Freeze(suppliedCuts);
        IStorageProvider? retainedLegacy = mixed?.RequireRetained(candidate, retained);
        var identity = await IndependentlyLocatedAsync(retainedDb, retained, candidateDb, candidate, ct, mixed);
        if (await ReadDbAsync(retainedDb, ct) is not null || await ReadDbAsync(candidateDb, ct) is not null
            || await V8WriterStorageAdmission.ReadAsync(retained, ct) is not null
            || await V8WriterStorageAdmission.ReadAsync(candidate, ct) is not null
            || mixed is not null && (await V8WriterStorageAdmission.ReadAsync(mixed.Live, ct) is not null
                || await V8WriterStorageAdmission.ReadAsync(retainedLegacy!, ct) is not null))
            throw new InvalidDataException("Existing or copied writer admission requires explicit recovery.");
        var sourceCut = await VerifyAsync(retainedDb, retained, cuts, budget, ct, requireSignedVolumeCreationProofs, retainedLegacy, mixed?.Budget);
        var candidateCut = await VerifyAsync(candidateDb, candidate, cuts, budget, ct, requireSignedVolumeCreationProofs, mixed?.Live, mixed?.Budget);
        if (sourceCut != candidateCut) throw new InvalidDataException("The independent PostgreSQL V8 cuts differ.");
        await QualifyAsync(candidate, explicitlyQualifyCompatibleS3, ct);
        if (mixed is not null) await QualifyAsync(mixed.Live, explicitlyQualifyCompatibleS3, ct);
        var closed = new State(cuts[0].Expected.DeploymentId, identity, candidateCut.Owners, candidateCut.Digest, null, Guid.NewGuid());
        candidateDb.Set<V8LocalWriterAdmissionRecord>().Add(new()
        {
            DeploymentId = closed.DeploymentId, StorageIdentitySha256 = closed.StorageIdentitySha256,
            VerifiedOwnerSetSha256 = closed.VerifiedOwnerSetSha256, VerifiedCutSha256 = closed.VerifiedCutSha256,
            Revision = closed.Revision,
        });
        await candidateDb.SaveChangesAsync(ct);
        if (!await ChangeMarkersAsync(candidate, mixed, null, closed, ct)
            || !await BothAsync(candidateDb, candidate, closed, ct, mixed))
            throw new InvalidDataException("Preparation incomplete; serving must remain refused.");
    }

    // Verification of a detached, independently restored mixed copy is not
    // writer admission. In particular the copied claim is deliberately left
    // bound to its original physical location; no markers or DB rows change.
    internal static async Task<int> VerifyDetachedClosedMixedCopyAsync(AppDbContext retainedDb, IStorageProvider retained,
        AppDbContext candidateDb, IStorageProvider candidate, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts,
        Guid expectedClosedRevision, bool allWritersStoppedAndSourceRetained, V8PairVerificationBudget budget,
        V8MixedLegacyStorageSet mixed, CancellationToken ct = default)
    {
        if (!allWritersStoppedAndSourceRetained || expectedClosedRevision == Guid.Empty)
            throw new InvalidDataException("Exact independently retained closed revision required.");
        var cuts = Freeze(suppliedCuts);
        var retainedLegacy = mixed.RequireRetained(candidate, retained);
        string targetIdentity = await IndependentlyLocatedAsync(retainedDb, retained, candidateDb, candidate, ct, mixed);
        var source = await ReadDbAsync(retainedDb, ct);
        if (source is null || source.WriterId is not null || source.Revision != expectedClosedRevision
            || source.DeploymentId != cuts[0].Expected.DeploymentId || source.StorageIdentitySha256 == targetIdentity
            || await ReadDbAsync(candidateDb, ct) != source)
            throw new InvalidDataException("The detached copy does not match the exact retained closed claim.");
        // These are detached object copies, not prepared writer locations.
        // Do not qualify storage, write a marker, or clear a copied claim.
        if (!await UnmarkedAsync())
            throw new InvalidDataException("Detached verification requires all four object copies unmarked.");
        var a = await VerifyAsync(retainedDb, retained, cuts, budget, ct, true, retainedLegacy, mixed.Budget);
        var b = await VerifyAsync(candidateDb, candidate, cuts, budget, ct, true, mixed.Live, mixed.Budget);
        if (a != b || a.Owners != source.VerifiedOwnerSetSha256 || a.Digest != source.VerifiedCutSha256)
            throw new InvalidDataException("The detached mixed logical cut differs.");
        // The signed cut covers referenced V8 data. A detached complete copy
        // must also match every retained physical object, without treating an
        // unreferenced object as reclaimable or modifying either copy.
        using var inventoryDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        inventoryDeadline.CancelAfter(budget.PerVerificationTimeout);
        var retainedObjects = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(retained, budget.MaxCiphertextBytes, inventoryDeadline.Token);
        var candidateObjects = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(candidate, budget.MaxCiphertextBytes, inventoryDeadline.Token);
        if (retainedObjects != candidateObjects
            || await ReadDbAsync(retainedDb, inventoryDeadline.Token) != source
            || await ReadDbAsync(candidateDb, inventoryDeadline.Token) != source
            || !await UnmarkedAsync())
            throw new InvalidDataException("The detached mixed cut differs or changed during verification.");
        return cuts.Length;

        async Task<bool> UnmarkedAsync()
            => await V8WriterStorageAdmission.ReadAsync(retained, ct) is null
                && await V8WriterStorageAdmission.ReadAsync(retainedLegacy, ct) is null
                && await V8WriterStorageAdmission.ReadAsync(candidate, ct) is null
                && await V8WriterStorageAdmission.ReadAsync(mixed.Live, ct) is null;
    }

    internal static async Task<Claim?> TryAcquireStoppedAsync(AppDbContext db, IStorageProvider storage,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts, bool allPreviousWritersStopped,
        V8PairVerificationBudget budget, CancellationToken ct = default, bool explicitlyQualifyCompatibleS3 = false,
        bool requireSignedVolumeCreationProofs = false, long futureCiphertextHeadroom = 0,
        V8MixedLegacyStorageSet? mixed = null)
    {
        if (mixed is not null && !requireSignedVolumeCreationProofs) return null;
        mixed?.ValidateLive(storage);
        if (!allPreviousWritersStopped || futureCiphertextHeadroom < 0
            || futureCiphertextHeadroom > budget.MaxCiphertextBytes) return null;
        var cuts = Freeze(suppliedCuts);
        string identity = Bind(await IdentityAsync(db, ct), storage, mixed);
        var state = await ReadDbAsync(db, ct);
        if (state is null || state.WriterId is not null || state.DeploymentId != cuts[0].Expected.DeploymentId
            || state.StorageIdentitySha256 != identity || !await BothAsync(db, storage, state, ct, mixed)) return null;
        var verified = await VerifyAsync(db, storage, cuts, budget, ct, requireSignedVolumeCreationProofs, mixed?.Live, mixed?.Budget);
        if (verified.Owners != state.VerifiedOwnerSetSha256 || verified.Digest != state.VerifiedCutSha256
            || verified.CiphertextBytes > budget.MaxCiphertextBytes - futureCiphertextHeadroom) return null;
        await QualifyAsync(storage, explicitlyQualifyCompatibleS3, ct);
        if (mixed is not null) await QualifyAsync(mixed.Live, explicitlyQualifyCompatibleS3, ct);
        var active = state with { WriterId = Guid.NewGuid(), Revision = Guid.NewGuid() };
        if (!await ChangeDbAsync(db, state, active, ct)) return null;
        // A DB CAS win is durable even when the following provider response is
        // ambiguous. Never compensate, clear by age, or return a usable claim.
        if (!await ChangeMarkersAsync(storage, mixed, state, active, ct)
            || !await BothAsync(db, storage, active, ct, mixed)) return null;
        return new(active, new());
    }

    internal static async Task<bool> TryCloseAfterDrainingAsync(Claim claim, AppDbContext db, IStorageProvider storage,
        AppDbContext freshBackupDb, IStorageProvider freshBackup, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts,
        bool allWritersStoppedAndBackupRetained, V8PairVerificationBudget budget, CancellationToken ct = default,
        bool explicitlyQualifyCompatibleS3 = false, IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? priorPinnedCuts = null,
        bool requireSignedVolumeCreationProofs = false, V8MixedLegacyStorageSet? mixed = null)
    {
        if (mixed is not null && !requireSignedVolumeCreationProofs) return false;
        ArgumentNullException.ThrowIfNull(claim);
        await claim.Drain.StopAndDrainAsync(ct);
        if (!allWritersStoppedAndBackupRetained) return false;
        var cuts = Freeze(suppliedCuts);
        var active = claim.Active;
        IStorageProvider? retainedLegacy = mixed?.RequireRetained(storage, freshBackup);
        string identity = await IndependentlyLocatedAsync(freshBackupDb, freshBackup, db, storage, ct, mixed);
        if (active.WriterId is null || V8SlotHistoryMaintenance.IsWriter(active.WriterId) || active.StorageIdentitySha256 != identity || active.DeploymentId != cuts[0].Expected.DeploymentId
            || !await BothAsync(db, storage, active, ct, mixed)
            // The new retained dump must contain the exact active DB claim;
            // its separate object set contains no writer marker.
            || await ReadDbAsync(freshBackupDb, ct) != active
            || await V8WriterStorageAdmission.ReadAsync(freshBackup, ct) is not null
            || mixed is not null && await V8WriterStorageAdmission.ReadAsync(retainedLegacy!, ct) is not null) return false;
        var current = await VerifyAsync(db, storage, cuts, budget, ct, requireSignedVolumeCreationProofs, mixed?.Live, mixed?.Budget);
        var backup = await VerifyAsync(freshBackupDb, freshBackup, cuts, budget, ct, requireSignedVolumeCreationProofs, retainedLegacy, mixed?.Budget);
        if (current != backup) return false;
        if (current.Owners != active.VerifiedOwnerSetSha256
            && !await VerifySignedExtensionAsync(db, freshBackupDb, active, cuts, priorPinnedCuts, ct)) return false;
        await QualifyAsync(storage, explicitlyQualifyCompatibleS3, ct);
        if (mixed is not null) await QualifyAsync(mixed.Live, explicitlyQualifyCompatibleS3, ct);
        var closed = active with { WriterId = null, Revision = Guid.NewGuid(), VerifiedOwnerSetSha256 = current.Owners, VerifiedCutSha256 = current.Digest };
        if (!await ChangeDbAsync(db, active, closed, ct)) return false;
        return await ChangeMarkersAsync(storage, mixed, active, closed, ct)
            && await BothAsync(db, storage, closed, ct, mixed);
    }

    // Offline closure is only permitted after the trusted operator has stopped
    // the actual host and drained its provider requests. A new in-process drain
    // cannot prove that external fact; the explicit assertion and fresh
    // independent exact ACTIVE dump are mandatory. No crash auto-recovery.
    internal static async Task<bool> TryCloseExternallyStoppedAsync(AppDbContext db, IStorageProvider storage,
        AppDbContext freshBackupDb, IStorageProvider freshBackup, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        Guid expectedWriter, Guid expectedRevision, bool allWritersStoppedAndDrainedAndBackupRetained,
        V8PairVerificationBudget budget, CancellationToken ct = default, bool explicitlyQualifyCompatibleS3 = false,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? priorPinnedCuts = null, bool requireSignedVolumeCreationProofs = false,
        V8MixedLegacyStorageSet? mixed = null)
    {
        if (!allWritersStoppedAndDrainedAndBackupRetained || expectedWriter == Guid.Empty || expectedRevision == Guid.Empty) return false;
        var active = await ReadDbAsync(db, ct);
        if (active is null || active.WriterId != expectedWriter || active.Revision != expectedRevision) return false;
        return await TryCloseAfterDrainingAsync(new(active, new()), db, storage, freshBackupDb, freshBackup,
            cuts, true, budget, ct, explicitlyQualifyCompatibleS3, priorPinnedCuts, requireSignedVolumeCreationProofs, mixed);
    }

    internal static async Task<(State State, bool Matches)?> InspectStoppedAsync(AppDbContext db, IStorageProvider storage, CancellationToken ct,
        V8MixedLegacyStorageSet? mixed = null)
    {
        var state = await ReadDbAsync(db, ct);
        if (state is null) return null;
        return (state, await MatchesAsync(db, storage, state, ct, mixed));
    }

    private static async Task QualifyAsync(IStorageProvider storage, bool explicitlyQualifyCompatibleS3, CancellationToken ct)
    {
        if (!V8WriterStorageAdmission.IsSupported(storage) && explicitlyQualifyCompatibleS3 && storage is S3StorageProvider compatible)
            await compatible.QualifyCompatibleV8ImmutableWriterAsync(true, ct);
        await V8WriterStorageAdmission.QualifyAsync(storage, ct);
    }

    internal static async Task<bool> MatchesAsync(AppDbContext db, IStorageProvider storage, State expected, CancellationToken ct = default,
        V8MixedLegacyStorageSet? mixed = null)
    {
        mixed?.ValidateLive(storage);
        return expected.StorageIdentitySha256 == Bind(await IdentityAsync(db, ct), storage, mixed)
            && await BothAsync(db, storage, expected, ct, mixed);
    }

    private static async Task<string> IndependentlyLocatedAsync(AppDbContext retainedDb, IStorageProvider retained,
        AppDbContext db, IStorageProvider storage, CancellationToken ct, V8MixedLegacyStorageSet? mixed)
    {
        var prior = await IdentityAsync(retainedDb, ct);
        var current = await IdentityAsync(db, ct);
        // Conservatively require different actual database names AND OIDs, not
        // merely different connection strings or DNS aliases. Storage identity
        // must also differ; physical external independence remains an operator gate.
        if (prior.Name == current.Name || prior.Oid == current.Oid || retained.RecoveryIdentity == storage.RecoveryIdentity)
            throw new InvalidDataException("Separate PostgreSQL databases and storage destinations required.");
        return Bind(current, storage, mixed);
    }

    internal static async Task RequireIndependentDatabaseAsync(AppDbContext source, AppDbContext restored, CancellationToken ct)
    {
        var a = await IdentityAsync(source, ct);
        var b = await IdentityAsync(restored, ct);
        if (ReferenceEquals(source, restored) || a.Name == b.Name || a.Oid == b.Oid)
            throw new InvalidDataException("Separate PostgreSQL database names and OIDs are required.");
    }

    private static async Task<DbIdentity> IdentityAsync(AppDbContext db, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null
            || db.Database.GetDbConnection() is not NpgsqlConnection conn || conn.State != System.Data.ConnectionState.Closed)
            throw new InvalidOperationException("Fresh PostgreSQL context required.");
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var command = new NpgsqlCommand("SELECT datname, oid::text FROM pg_catalog.pg_database WHERE datname = current_database()", conn);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new InvalidDataException("PostgreSQL database identity unavailable.");
            var result = new DbIdentity(reader.GetString(0), reader.GetString(1));
            if (await reader.ReadAsync(ct) || string.IsNullOrEmpty(result.Name) || string.IsNullOrEmpty(result.Oid))
                throw new InvalidDataException("Invalid PostgreSQL database identity.");
            return result;
        }
        finally { await db.Database.CloseConnectionAsync(); }
    }

    private static string Bind(DbIdentity db, IStorageProvider storage, V8MixedLegacyStorageSet? mixed)
        => Digest(JsonSerializer.SerializeToUtf8Bytes(mixed is null
            ? new[] { Version, db.Name, db.Oid, storage.RecoveryIdentity }
            : new[] { "v8-postgresql-mixed-writer-v1", db.Name, db.Oid, storage.RecoveryIdentity, mixed.Live.RecoveryIdentity }));
    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static bool IsDigest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static byte[] Encode(State state) => JsonSerializer.SerializeToUtf8Bytes(new { Format = Version, State = state });

    private static V8QuiescedLocalPair.VolumeCut[] Freeze(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied)
    {
        var cuts = V8QuiescedLocalPair.FreezeCuts(supplied).OrderBy(c => c.Expected.VolumeId).ToArray();
        if (cuts.Any(c => c.Expected.DeploymentId == Guid.Empty || c.Expected.DeploymentId != cuts[0].Expected.DeploymentId
            || c.Expected.VolumeId == Guid.Empty || c.Expected.KeyEpoch != 1 || c.Expected.CatalogRevision < 0
            || c.Expected.CatalogRevision > V8PairedSnapshotVerifier.MaxReceipts
            || c.IndependentlyPinnedOwner.UserId.Length is < 1 or > 256 || !IsDigest(c.IndependentlyPinnedOwner.Fingerprint)))
            throw new InvalidDataException("Invalid complete pinned PostgreSQL V8 owner set.");
        return cuts;
    }

    internal static async Task<V8QuiescedLocalPair.VolumeCut[]> ReadCurrentPinnedCutsAsync(AppDbContext db,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedPins, CancellationToken ct = default, bool allowSignedExtensions = false, bool requireSignedVolumeCreationProofs = false)
    {
        var pins = Freeze(suppliedPins);
        if (!db.Database.IsNpgsql()) throw new InvalidOperationException("PostgreSQL required.");
        var actual = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (actual.Length > V8QuiescedLocalPair.MaxPairedVolumes || pins.Length > actual.Length || !allowSignedExtensions && pins.Length != actual.Length)
            throw new InvalidDataException("The prepared PostgreSQL writer authority set changed.");
        var derived = pins.Select(pin =>
        {
            var scope = actual.SingleOrDefault(v => v.DeploymentId == pin.Expected.DeploymentId && v.VolumeId == pin.Expected.VolumeId
                && v.OwnerId == pin.IndependentlyPinnedOwner.UserId && v.KeyEpoch == pin.Expected.KeyEpoch
                && v.ProtocolVersion == 8 && !v.IsRetired);
            if (scope?.CatalogRevision is not long revision || revision < 0 || revision > V8PairedSnapshotVerifier.MaxReceipts)
                throw new InvalidDataException("The pinned PostgreSQL V8 authority is unavailable.");
            return pin with { Expected = pin.Expected with { CatalogRevision = revision } };
        }).ToList();
        foreach (var row in actual.Where(v => !pins.Any(p => p.Expected.VolumeId == v.VolumeId)))
        {
            var ownerPins = pins.Where(p => p.IndependentlyPinnedOwner.UserId == row.OwnerId).Select(p => p.IndependentlyPinnedOwner.Fingerprint)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (!allowSignedExtensions || ownerPins.Length != 1 || row.DeploymentId != pins[0].Expected.DeploymentId
                || row.VolumeId == Guid.Empty || row.KeyEpoch != 1 || row.ProtocolVersion != 8 || row.IsRetired
                || row.CatalogRevision is not long revision || revision < 0 || revision > V8PairedSnapshotVerifier.MaxReceipts)
                throw new InvalidDataException("An extra V8 volume is not within the independently pinned owner set.");
            var ownerPin = new V8SlotSignerPin(row.OwnerId, ownerPins[0].ToUpperInvariant());
            if (!await new V8VolumeBootstrap(db).VerifyCreationProofAsync(row.DeploymentId, row.VolumeId, ownerPin, ct))
                throw new InvalidDataException("An extra V8 volume lacks a verified signed creation proof.");
            derived.Add(new(new(row.DeploymentId, row.VolumeId, 1, revision), ownerPin));
        }
        if (requireSignedVolumeCreationProofs)
        {
            var bootstrap = new V8VolumeBootstrap(db);
            foreach (var cut in derived)
                if (!await bootstrap.VerifyCreationProofAsync(cut.Expected.DeploymentId, cut.Expected.VolumeId, cut.IndependentlyPinnedOwner, ct))
                    throw new InvalidDataException("A pinned V8 volume lacks a verified signed creation proof.");
        }
        return Freeze(derived);
    }

    private static async Task<Cut> VerifyAsync(AppDbContext db, IStorageProvider storage,
        V8QuiescedLocalPair.VolumeCut[] cuts, V8PairVerificationBudget budget, CancellationToken ct, bool requireSignedVolumeCreationProofs,
        IStorageProvider? legacy = null, V8PairVerificationBudget? legacyBudget = null)
        => (await VerifyDetailedAsync(db, storage, cuts, budget, ct, requireSignedVolumeCreationProofs, legacy, legacyBudget)).Cut;

    private static async Task<DetailedCut> VerifyDetailedAsync(AppDbContext db, IStorageProvider storage,
        V8QuiescedLocalPair.VolumeCut[] cuts, V8PairVerificationBudget budget, CancellationToken ct, bool requireSignedVolumeCreationProofs,
        IStorageProvider? legacy = null, V8PairVerificationBudget? legacyBudget = null)
    {
        if (!(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("Current PostgreSQL V8 schema required.");
        string logical = await V8PostgreSqlLogicalCut.ComputeAsync(db, ct);
        var scopes = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (scopes.Length != cuts.Length || cuts.Any(c => !scopes.Any(v => v.DeploymentId == c.Expected.DeploymentId
            && v.VolumeId == c.Expected.VolumeId && v.KeyEpoch == c.Expected.KeyEpoch && v.CatalogRevision == c.Expected.CatalogRevision
            && v.OwnerId == c.IndependentlyPinnedOwner.UserId && v.ProtocolVersion == 8 && !v.IsRetired)))
            throw new InvalidDataException("The cuts do not exactly cover all active PostgreSQL V8 authorities.");
        _ = await V8StoppedControlPlaneVerifier.VerifyAsync(db, cuts, budget.PerVerificationTimeout, ct, requireSignedVolumeCreationProofs);
        var reports = new List<V8QuiescedLocalPair.VolumeReport>();
        long bytes = 0;
        foreach (var cut in cuts)
        {
            var report = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage, cut.Expected,
                cut.IndependentlyPinnedOwner, ct, budget);
            bytes = checked(bytes + report.CiphertextBytes);
            if (bytes > budget.MaxCiphertextBytes || !IsDigest(report.ReferencedCiphertextSetSha256))
                throw new InvalidDataException("Complete signed object set exceeds its bound or lacks a digest.");
            reports.Add(new(cut.Expected, report));
        }
        if (logical != await V8PostgreSqlLogicalCut.ComputeAsync(db, ct))
            throw new InvalidDataException("PostgreSQL logical cut changed during stopped verification.");
        string owners = OwnerSetDigest(cuts);
        V8MixedLegacyCutVerifier.Cut? legacyCut = null;
        if (legacy is not null) legacyCut = await V8MixedLegacyCutVerifier.ComputeAsync(db, legacy, true,
                legacyBudget ?? throw new InvalidDataException("Explicit mixed legacy verification budget required."), ct);
        return new(new(owners, CutDigest(owners, logical, reports, legacyCut), bytes), logical, reports.ToArray(), legacyCut);
    }

    private static string CutDigest(string owners, string logical, IEnumerable<V8QuiescedLocalPair.VolumeReport> reports,
        V8MixedLegacyCutVerifier.Cut? legacyCut)
    {
        string digest = Digest(JsonSerializer.SerializeToUtf8Bytes(new
        {
            Format = Version, Owners = owners, Logical = logical,
            Volumes = reports.Select(r => new { r.Expected, r.Report.CatalogRevision, r.Report.Files,
                r.Report.CompletedReceipts, r.Report.Objects, r.Report.CiphertextBytes,
                r.Report.ReferencedCiphertextSetSha256 }).ToArray(),
        }));
        if (legacyCut is not null)
            digest = Digest(JsonSerializer.SerializeToUtf8Bytes(new { Format = "v8-postgresql-mixed-cut-v1", V8 = digest, Legacy = legacyCut }));
        return digest;
    }

    internal static string OwnerSetDigest(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts)
        => Digest(JsonSerializer.SerializeToUtf8Bytes(Freeze(cuts).Select(c => new
        {
            c.Expected.DeploymentId, c.Expected.VolumeId, c.Expected.KeyEpoch,
            c.IndependentlyPinnedOwner.UserId, c.IndependentlyPinnedOwner.Fingerprint,
        }).ToArray()));

    // A monotone expansion is explicit: the independent prior set must hash to
    // the active claim, no old authority may disappear/change, and every new
    // volume requires a valid signed creation by an already independently pinned owner.
    private static async Task<bool> VerifySignedExtensionAsync(AppDbContext db, AppDbContext backup,
        State active, V8QuiescedLocalPair.VolumeCut[] final, IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? suppliedPrior, CancellationToken ct)
    {
        if (suppliedPrior is null) return false;
        var prior = Freeze(suppliedPrior);
        if (OwnerSetDigest(prior) != active.VerifiedOwnerSetSha256 || final.Length <= prior.Length
            || prior.Any(p => !final.Any(f => f.Expected.DeploymentId == p.Expected.DeploymentId && f.Expected.VolumeId == p.Expected.VolumeId
                && f.Expected.KeyEpoch == p.Expected.KeyEpoch && f.IndependentlyPinnedOwner == p.IndependentlyPinnedOwner))) return false;
        foreach (var added in final.Where(f => !prior.Any(p => p.Expected.VolumeId == f.Expected.VolumeId)))
        {
            var pin = added.IndependentlyPinnedOwner;
            if (!prior.Any(p => p.IndependentlyPinnedOwner == pin)
                || !await new V8VolumeBootstrap(db).VerifyCreationProofAsync(added.Expected.DeploymentId, added.Expected.VolumeId, pin, ct)
                || !await new V8VolumeBootstrap(backup).VerifyCreationProofAsync(added.Expected.DeploymentId, added.Expected.VolumeId, pin, ct)) return false;
        }
        return true;
    }

    internal static Task<int> LockActiveDbAsync(AppDbContext db, State active, CancellationToken ct)
        => db.Set<V8LocalWriterAdmissionRecord>().Where(r => r.Key == V8LocalWriterAdmissionRecord.PrimaryKey
            && active.WriterId != null && r.DeploymentId == active.DeploymentId && r.StorageIdentitySha256 == active.StorageIdentitySha256
            && r.VerifiedOwnerSetSha256 == active.VerifiedOwnerSetSha256 && r.VerifiedCutSha256 == active.VerifiedCutSha256
            && r.WriterId == active.WriterId && r.Revision == active.Revision)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.Revision, r => r.Revision), ct);

    private static async Task<State?> ReadDbAsync(AppDbContext db, CancellationToken ct)
    {
        var rows = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().Take(2).ToArrayAsync(ct);
        if (rows.Length == 0) return null;
        if (rows.Length != 1 || rows[0].Key != V8LocalWriterAdmissionRecord.PrimaryKey)
            throw new InvalidDataException("Invalid PostgreSQL V8 admission cardinality.");
        var r = rows[0];
        if (r.DeploymentId == Guid.Empty || r.Revision == Guid.Empty || r.WriterId == Guid.Empty
            || !IsDigest(r.StorageIdentitySha256) || !IsDigest(r.VerifiedOwnerSetSha256) || !IsDigest(r.VerifiedCutSha256))
            throw new InvalidDataException("Invalid PostgreSQL V8 admission shape.");
        return new(r.DeploymentId, r.StorageIdentitySha256, r.VerifiedOwnerSetSha256, r.VerifiedCutSha256, r.WriterId, r.Revision);
    }
    private static async Task<bool> BothAsync(AppDbContext db, IStorageProvider storage, State expected, CancellationToken ct,
        V8MixedLegacyStorageSet? mixed = null)
    {
        byte[] encoded = Encode(expected);
        return await ReadDbAsync(db, ct) == expected && (await V8WriterStorageAdmission.ReadAsync(storage, ct)) is { } marker
            && marker.AsSpan().SequenceEqual(encoded) && (mixed is null
                || (await V8WriterStorageAdmission.ReadAsync(mixed.Live, ct)) is { } legacy && legacy.AsSpan().SequenceEqual(encoded));
    }

    private static async Task<bool> ChangeMarkersAsync(IStorageProvider storage, V8MixedLegacyStorageSet? mixed,
        State? expected, State next, CancellationToken ct)
    {
        // DB CAS already succeeded. A partial or lost marker response is never
        // compensated: every exact mixed witness must be present, including the
        // old bucket marker that also fences ordinary-only startup.
        byte[]? old = expected is null ? null : Encode(expected);
        byte[] replacement = Encode(next);
        return await V8WriterStorageAdmission.CompareExchangeAsync(storage, old, replacement, ct)
            && (mixed is null || await V8WriterStorageAdmission.CompareExchangeAsync(mixed.Live, old, replacement, ct));
    }
    private static async Task<bool> ChangeDbAsync(AppDbContext db, State expected, State next, CancellationToken ct)
        => await db.Set<V8LocalWriterAdmissionRecord>().Where(r => r.Key == V8LocalWriterAdmissionRecord.PrimaryKey
            && r.DeploymentId == expected.DeploymentId && r.StorageIdentitySha256 == expected.StorageIdentitySha256
            && r.VerifiedOwnerSetSha256 == expected.VerifiedOwnerSetSha256 && r.VerifiedCutSha256 == expected.VerifiedCutSha256
            && r.WriterId == expected.WriterId && r.Revision == expected.Revision)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.WriterId, next.WriterId).SetProperty(r => r.Revision, next.Revision)
                .SetProperty(r => r.VerifiedCutSha256, next.VerifiedCutSha256)
                .SetProperty(r => r.VerifiedOwnerSetSha256, next.VerifiedOwnerSetSha256), ct) == 1;
}
