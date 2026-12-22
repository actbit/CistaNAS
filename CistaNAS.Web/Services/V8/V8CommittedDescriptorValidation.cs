using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;

namespace CistaNAS.Web.Services.V8;

/// <summary>Validates content identity after the caller's separate owner or recipient authorization query.
/// This is not an authorization check or a reusable read grant.</summary>
internal static class V8CommittedDescriptorValidation
{
    internal static V8FileDescriptor? Validate(V8FileDekContext scope, string canonicalOwner, long expectedGeneration,
        V8FileDescriptorRecord file, Guid committedSaveId, byte[] receiptIntentSha256)
    {
        if (expectedGeneration < 1 || file.Generation != expectedGeneration || file.KeyEpoch != scope.KeyEpoch
            || file.DeploymentId != scope.DeploymentId || file.VolumeId != scope.VolumeId || file.FileId != scope.FileId
            || file.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || file.ObjectManifest is not { Length: >= 1 and <= 1024 } serializedManifest
            || committedSaveId == Guid.Empty || receiptIntentSha256 is not { Length: 32 })
            return null;

        V8StagedObjectManifest? manifest;
        try { manifest = JsonSerializer.Deserialize<V8StagedObjectManifest>(serializedManifest); }
        catch (JsonException) { return null; }
        if (!V8StagedObjectManifest.IsValid(manifest) || manifest!.SaveId != committedSaveId)
            return null;

        var dek = new V8FileDekRecord(file.DekFormat, file.DeploymentId, file.VolumeId, file.FileId,
            file.KeyEpoch, file.EncodedDek);
        if (!V8FileDekRecords.MatchesForStorage(dek, scope)) return null;

        var intent = V8SaveOperationIntent.Create(scope, canonicalOwner, expectedGeneration - 1,
            file.EncryptedMetadata, dek, manifest);
        return CryptographicOperations.FixedTimeEquals(intent.Sha256, receiptIntentSha256)
            ? new(expectedGeneration, file.EncryptedMetadata, dek, manifest,
                file.OwnerProofSignature is { Length: 3309 } signature
                    ? new(new(scope, expectedGeneration), canonicalOwner, SHA256.HashData(file.EncryptedMetadata), signature)
                    : null)
            : null;
    }
}
