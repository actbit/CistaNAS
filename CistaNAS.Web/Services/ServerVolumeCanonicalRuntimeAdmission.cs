using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Joins the non-expiring storage and database admissions. An
/// interrupted transition deliberately leaves a blocked pair for explicit
/// stopped recovery. Never auto-clear or reacquire an abandoned claim.</summary>
internal sealed class ServerVolumeCanonicalRuntimeAdmission(IServiceScopeFactory scopes)
{
    internal sealed record StorageState(Guid DeploymentId, string StorageIdentitySha256, Guid? WriterId, Guid Revision);
    internal sealed record StoredState(StorageState State, byte[] Encoded);
    private readonly ServerVolumeCanonicalDatabaseAdmission database = new(scopes);

    internal static async Task<ServerVolumeCanonicalDatabaseAdmission.Binding> PrepareAsync(AppDbContext retainedDb,
        IStorageProvider retained, AppDbContext candidateDb, IStorageProvider candidate, bool stoppedAndRetained, CancellationToken ct,
        bool allowCompatible = false)
    {
        if (await ReadAsync(candidate, ct) is not null || await ReadAsync(retained, ct) is not null)
            throw new InvalidDataException("An existing storage admission requires explicit verified recovery.");
        if (!CanonicalStorageAdmission.IsSupported(candidate))
        {
            var checkedPair = await ServerVolumeCanonicalPairVerifier.VerifyAsync(retainedDb, retained,
                candidateDb, candidate, stoppedAndRetained, ct);
            if (await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(retainedDb, retained, ct) != checkedPair.Volumes
                || await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(candidateDb, candidate, ct) != checkedPair.Volumes)
                throw new InvalidDataException("The candidate is not an independent canonical ready pair.");
            await CanonicalStorageAdmission.QualifyIfNeededAsync(candidate, allowCompatible, ct);
        }
        var binding = await ServerVolumeCanonicalDatabaseAdmission.PrepareAsync(retainedDb, retained,
            candidateDb, candidate, stoppedAndRetained, ct);
        var closed = new StorageState(binding.DeploymentId, binding.StorageIdentitySha256, null, Guid.NewGuid());
        byte[] encoded = Encode(closed);
        if (!await CanonicalStorageAdmission.CompareExchangeAsync(candidate, null, encoded, ct)
            || !Matches(await ReadAsync(candidate, ct), encoded))
            throw new InvalidDataException("Canonical deployment preparation is incomplete; ordinary serving remains refused.");
        return binding;
    }

    internal sealed record ReboundCandidate(ServerVolumeCanonicalDatabaseAdmission.Binding Binding,
        ServerVolumeCanonicalPairVerifier.Report Verified);

    internal static Task<ReboundCandidate> RebindStoppedCandidateAsync(AppDbContext retainedDb,
        IStorageProvider retained, AppDbContext candidateDb, IStorageProvider candidate,
        bool stoppedAndRetained, CancellationToken ct, bool allowCompatible = false)
        => RebindCandidateAsync(retainedDb, retained, candidateDb, candidate, stoppedAndRetained, null, ct, allowCompatible);

    internal static Task<ReboundCandidate> RecoverCrashedCandidateAsync(AppDbContext retainedDb,
        IStorageProvider retained, AppDbContext candidateDb, IStorageProvider candidate,
        ServerVolumeCanonicalPairVerifier.CrashedClaim crashed, bool stoppedAndRetained, CancellationToken ct,
        bool allowCompatible = false)
        => RebindCandidateAsync(retainedDb, retained, candidateDb, candidate, stoppedAndRetained, crashed, ct, allowCompatible);

    private static async Task<ReboundCandidate> RebindCandidateAsync(AppDbContext retainedDb,
        IStorageProvider retained, AppDbContext candidateDb, IStorageProvider candidate,
        bool stoppedAndRetained, ServerVolumeCanonicalPairVerifier.CrashedClaim? crashed, CancellationToken ct, bool allowCompatible)
    {
        var prior = crashed is null
            ? await ServerVolumeCanonicalPairVerifier.VerifyAsync(retainedDb, retained, candidateDb, candidate, stoppedAndRetained, ct)
            : await ServerVolumeCanonicalPairVerifier.VerifyCrashedPairAsync(retainedDb, retained, candidateDb, candidate, crashed, stoppedAndRetained, ct);
        if (crashed is null && (await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(retainedDb, retained, ct) != prior.Volumes
            || await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(candidateDb, candidate, ct) != prior.Volumes))
            throw new InvalidDataException("The independent stopped canonical copy differs from its serving inventory.");
        var state = await candidateDb.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking()
            .SingleOrDefaultAsync(x => x.Key == ServerVolumeCanonicalDeploymentRecord.PrimaryKey, ct)
            ?? throw new InvalidDataException("The retained pair has no closed canonical deployment binding.");
        var oldMarker = await ReadAsync(candidate, ct)
            ?? throw new InvalidDataException("The retained pair has no closed canonical storage marker.");
        string identity = ServerVolumeCanonicalDatabaseAdmission.StorageIdentityDigest(candidate);
        Guid? expectedWriter = crashed?.WriterId;
        if (state.WriterId != expectedWriter || oldMarker.State.WriterId != expectedWriter
            || identity == state.StorageIdentitySha256)
            throw new InvalidDataException("Rebinding or crashed recovery requires the exact deployment restored to a new independent storage identity.");
        await CanonicalStorageAdmission.QualifyIfNeededAsync(candidate, allowCompatible, ct);
        var binding = new ServerVolumeCanonicalDatabaseAdmission.Binding(Guid.NewGuid(), identity);
        Guid revision = Guid.NewGuid();
        int updated = await candidateDb.Set<ServerVolumeCanonicalDeploymentRecord>()
            .Where(x => x.Key == state.Key && x.DeploymentId == state.DeploymentId
                && x.Revision == state.Revision && x.WriterId == expectedWriter)
            .ExecuteUpdateAsync(set => set.SetProperty(x => x.DeploymentId, binding.DeploymentId)
                .SetProperty(x => x.WriterId, (Guid?)null)
                .SetProperty(x => x.StorageIdentitySha256, identity)
                .SetProperty(x => x.VerifiedAuthoritySha256, prior.AuthoritySha256)
                .SetProperty(x => x.VerifiedObjectSetSha256, prior.ObjectSetSha256)
                .SetProperty(x => x.Revision, revision), ct);
        if (updated != 1) throw new InvalidDataException("The candidate DB binding changed; preserve the retained pair.");
        byte[] encoded = Encode(new StorageState(binding.DeploymentId, identity, null, Guid.NewGuid()));
        if (!await CanonicalStorageAdmission.CompareExchangeAsync(candidate, oldMarker.Encoded, encoded, ct)
            || !Matches(await ReadAsync(candidate, ct), encoded))
            throw new InvalidDataException("The candidate rebinding is incomplete; serving remains refused.");
        var verified = crashed is null
            ? await ServerVolumeCanonicalPairVerifier.VerifyReboundPairAsync(retainedDb, retained, candidateDb, candidate,
                prior, state.DeploymentId, binding, stoppedAndRetained, ct)
            : await ServerVolumeCanonicalPairVerifier.VerifyRecoveredPairAsync(retainedDb, retained, candidateDb, candidate,
                prior, crashed, binding, stoppedAndRetained, ct);
        return new(binding, verified);
    }

    internal static async Task<ServerVolumeCanonicalDatabaseAdmission.Binding> ReadReadyBindingAsync(
        AppDbContext db, IStorageProvider storage, CancellationToken ct, bool allowCompatible = false)
    {
        _ = await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(db, storage, ct);
        var state = await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking()
            .SingleOrDefaultAsync(x => x.Key == ServerVolumeCanonicalDeploymentRecord.PrimaryKey, ct)
            ?? throw new InvalidOperationException("Canonical serving requires a prepared independent bound pair.");
        if (state.WriterId is not null || state.StorageIdentitySha256 != ServerVolumeCanonicalDatabaseAdmission.StorageIdentityDigest(storage))
            throw new InvalidOperationException("Canonical serving is not bound to this stopped storage.");
        await CanonicalStorageAdmission.QualifyIfNeededAsync(storage, allowCompatible, ct);
        return new(state.DeploymentId, state.StorageIdentitySha256);
    }

    internal async Task<ServerVolumeCanonicalDatabaseAdmission.Claim?> TryAcquireAsync(
        ServerVolumeCanonicalDatabaseAdmission.Binding binding, IStorageProvider storage, CancellationToken ct)
    {
        if (!CanonicalStorageAdmission.IsSupported(storage)) return null;
        var initial = await ReadAsync(storage, ct);
        if (initial is null || initial.State.DeploymentId != binding.DeploymentId
            || initial.State.StorageIdentitySha256 != binding.StorageIdentitySha256 || initial.State.WriterId is not null)
            return null;
        var claim = await database.TryAcquireAsync(binding.DeploymentId, storage, ct);
        if (claim is null) return null;
        var opened = initial.State with { WriterId = claim.WriterId, Revision = claim.Revision };
        byte[] encoded = Encode(opened);
        if (!await CanonicalStorageAdmission.CompareExchangeAsync(storage, initial.Encoded, encoded, ct)
            || !Matches(await ReadAsync(storage, ct), encoded))
            throw new InvalidDataException("Canonical storage admission outcome is incomplete; keep the database claim blocked.");
        return claim;
    }

    internal async Task<bool> ReleaseAsync(ServerVolumeCanonicalDatabaseAdmission.Claim claim,
        IStorageProvider storage, bool writersDrained, CancellationToken ct)
    {
        if (!writersDrained || !CanonicalStorageAdmission.IsSupported(storage)) return false;
        var current = await ReadAsync(storage, ct);
        if (current is null || current.State.DeploymentId != claim.DeploymentId
            || current.State.WriterId != claim.WriterId || current.State.Revision != claim.Revision
            || current.State.StorageIdentitySha256 != ServerVolumeCanonicalDatabaseAdmission.StorageIdentityDigest(storage))
            return false;
        var closed = current.State with { WriterId = null, Revision = Guid.NewGuid() };
        byte[] encoded = Encode(closed);
        if (!await CanonicalStorageAdmission.CompareExchangeAsync(storage, current.Encoded, encoded, ct)
            || !Matches(await ReadAsync(storage, ct), encoded))
            return false; // database remains non-expiring and claimed
        return await database.ReleaseAsync(claim, writersDrained: true, ct);
    }

    internal static async Task<StoredState?> ReadAsync(IStorageProvider storage, CancellationToken ct)
    {
        using var buffer = new BoundedAdmissionStream();
        if (!await storage.CopyToAsync(CanonicalStorageAdmission.Key, buffer, ct)) return null;
        byte[] bytes = buffer.ToArray();
        StorageState state;
        try { state = JsonSerializer.Deserialize<StorageState>(bytes)
            ?? throw new InvalidDataException("Canonical storage admission is invalid."); }
        catch (JsonException ex) { throw new InvalidDataException("Canonical storage admission is invalid.", ex); }
        if (state.DeploymentId == Guid.Empty || state.Revision == Guid.Empty
            || state.WriterId == Guid.Empty || string.IsNullOrWhiteSpace(state.StorageIdentitySha256)
            || !ServerVolumeCanonicalDatabaseAdmission.IsDigest(state.StorageIdentitySha256)
            || !bytes.AsSpan().SequenceEqual(Encode(state)))
            throw new InvalidDataException("Canonical storage admission is not in its exact bound shape.");
        return new(state, bytes);
    }

    internal static async Task RequireOrdinaryStorageEmptyAsync(IStorageProvider storage, CancellationToken ct)
    {
        if (await ReadAsync(storage, ct) is not null)
            throw new InvalidOperationException("Canonical storage admission requires the verified canonical lifecycle; ordinary startup is refused.");
    }

    private static byte[] Encode(StorageState state) => JsonSerializer.SerializeToUtf8Bytes(state);
    private static bool Matches(StoredState? state, byte[] encoded) => state is not null
        && state.Encoded.AsSpan().SequenceEqual(encoded);

    private sealed class BoundedAdmissionStream : MemoryStream
    {
        private void Check(int count)
        {
            if (count < 0 || Position > CanonicalStorageAdmission.MaxBytes - count)
                throw new InvalidDataException("Canonical storage admission exceeds its bounded shape.");
        }
        public override void Write(byte[] buffer, int offset, int count)
        { Check(count); base.Write(buffer, offset, count); }
        public override void Write(ReadOnlySpan<byte> buffer)
        { Check(buffer.Length); base.Write(buffer); }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        { Check(count); return base.WriteAsync(buffer, offset, count, ct); }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        { Check(buffer.Length); return base.WriteAsync(buffer, ct); }
        public override void WriteByte(byte value)
        { Check(1); base.WriteByte(value); }
    }
}
