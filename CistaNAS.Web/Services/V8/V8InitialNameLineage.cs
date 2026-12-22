using System.Security.Cryptography;
using CistaNAS.Web.Identity;

namespace CistaNAS.Web.Services.V8;

/// <summary>Immutable initial naming anchor, unlike a mutable path or the current file generation.</summary>
internal sealed record V8InitialNameLineage(Guid SaveId, long Generation, byte[] Sha256)
{
    internal static bool TryRead(V8FileDescriptorRecord? descriptor, out V8InitialNameLineage? lineage)
    {
        lineage = null;
        if (descriptor is null || (descriptor.InitialNameSaveId is null
            && descriptor.InitialNameGeneration is null && descriptor.InitialNameSha256 is null))
            return true;
        if (descriptor.InitialNameSaveId is not { } save || save == Guid.Empty
            || descriptor.InitialNameGeneration != 1 || descriptor.InitialNameSha256 is not { Length: 32 } digest
            || descriptor.Generation < 1)
            return false;
        lineage = new(save, 1, digest.ToArray());
        return true;
    }

    internal V8StagedObjectManifest Stamp(V8StagedObjectManifest manifest) => manifest with
    {
        NamedCreateSha256 = Sha256,
        InitialNameSaveId = SaveId,
        InitialNameGeneration = Generation,
    };

    internal static bool Matches(V8InitialNameLineage? stored, V8StagedObjectManifest manifest)
        => stored is null ? !manifest.HasAnyNameLineage :
            manifest.InitialNameSaveId == stored.SaveId && manifest.InitialNameGeneration == stored.Generation
            && manifest.NamedCreateSha256 is { Length: 32 } digest
            && CryptographicOperations.FixedTimeEquals(digest, stored.Sha256);
}
