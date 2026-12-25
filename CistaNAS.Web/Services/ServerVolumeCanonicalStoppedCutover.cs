using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Import only an independently restored stopped candidate. The source
/// is read-only and retained. An interrupted candidate remains unqualified, never
/// causes a legacy fallback, and is not automatically deleted or promoted.</summary>
internal static class ServerVolumeCanonicalStoppedCutover
{
    internal static async Task<ServerVolumeCanonicalPairVerifier.CutoverReport> ImportCandidateAsync(
        AppDbContext retainedDb, IStorageProvider retainedStorage,
        AppDbContext candidateDb, IStorageProvider candidateStorage, IServiceScopeFactory candidateScopes,
        bool operatorConfirmedAllWritersStoppedAndRetainedPrior, CancellationToken ct)
    {
        var prior = await ServerVolumeCanonicalPairVerifier.VerifyAsync(retainedDb, retainedStorage,
            candidateDb, candidateStorage, operatorConfirmedAllWritersStoppedAndRetainedPrior, ct);
        using var scope = candidateScopes.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var metadata = new VolumeMetadataStore(candidateStorage);
        var lifecycle = new ServerVolumePasswordWrapLifecycle(candidateScopes);
        foreach (string name in await metadata.ListVolumeNamesAsync(ct))
        {
            ct.ThrowIfCancellationRequested();
            var header = await metadata.LoadAsync(name, ct) ?? throw new InvalidDataException("A candidate header disappeared.");
            if (!header.Encrypted || header.IsE2ee || header.ServerPasswordWrapAuthority is not null)
                continue;
            // Older server-encrypted headers have no stable ID. Assign it on
            // the candidate only; ciphertext/catalog bytes must remain unchanged.
            if (string.IsNullOrEmpty(header.VolumeId)) header.EnsureVolumeId();
            var plan = await ServerVolumePasswordWrapImportPlan.PlanAsync(accounts, [header], ct);
            Guid prepared = await lifecycle.PrepareBoundAsync(header, plan, ct);
            header.ServerPasswordWrapAuthority = VolumeHeader.CanonicalServerPasswordWraps;
            header.UserKeys = header.UserKeys.Where(p => p.Value.WrapType == "ecdh")
                .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
            await metadata.SaveAsync(name, header, ct);
            var persisted = await metadata.LoadAsync(name, ct)
                ?? throw new InvalidDataException("The candidate canonical header did not persist.");
            if (persisted.VolumeId != header.VolumeId || persisted.Name != header.Name
                || !await candidateStorage.ExistsAsync(name + "/catalog.json", ct))
                throw new InvalidDataException("The candidate stripped header or catalog failed its readback.");
            await lifecycle.ActivatePreparedAsync(persisted, prepared, ct);
        }
        return await ServerVolumeCanonicalPairVerifier.VerifyCandidateCutoverAsync(retainedDb, retainedStorage,
            candidateDb, candidateStorage, prior, operatorConfirmedAllWritersStoppedAndRetainedPrior, ct);
    }
}
