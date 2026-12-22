using System.Security.Cryptography;
using Amazon.S3;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Dormant finite writer. Caller supplies trusted owner and current file scope.
/// Exact admission persists before every conditional object create; no object I/O under DB locks.</summary>
internal sealed class V8AdmittedObjectStaging(
    V8DurableUploadAdmission admission, V8FileDescriptorStore descriptors, IStorageProvider storage)
{
    internal Task<V8AdmissionResult> BeginAsync(V8AdmissionPlan plan, string owner, CancellationToken ct = default)
    {
        RequireImmutable();
        return admission.BeginAsync(plan, owner, ct);
    }

    internal async Task<V8AdmissionResult> StageOrdinalAsync(V8AdmissionOrdinal request, string owner,
        ReadOnlyMemory<byte> ciphertext, CancellationToken ct = default)
    {
        RequireImmutable();
        if (request is null || request.Length is < 1 or > V8StagedObjectManifest.MaxChunkBytes
            || request.Length != ciphertext.Length || request.Sha256 is not { Length: 32 })
            return V8AdmissionResult.Invalid;

        var exact = request with { Sha256 = request.Sha256.ToArray() };
        byte[] body = ciphertext.ToArray();
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(body), exact.Sha256))
            return V8AdmissionResult.Invalid;
        var bound = await admission.BindOrdinalAsync(exact, owner, ct);
        if (bound is not (V8AdmissionResult.Bound or V8AdmissionResult.AlreadyBound)) return bound;

        ct.ThrowIfCancellationRequested();
        string key = V8StagedObjectManifest.ObjectKey(exact.Scope, exact.SaveId, exact.Ordinal);
        using var source = new MemoryStream(body, writable: false);
        Exception? uncertainWrite = null;
        try { _ = await storage.TryCreateImmutableAsync(key, source, ct); }
        catch (Exception ex) when (!ct.IsCancellationRequested
            && ex is IOException or HttpRequestException or AmazonS3Exception)
        { uncertainWrite = ex; }
        try { _ = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, key,
            new(exact.Ordinal, exact.Length, exact.Sha256), ct); }
        catch (Exception ex) when (uncertainWrite is not null && ex is not OperationCanceledException)
        {
            throw new IOException("An uncertain admitted V8 object write could not be reconciled.",
                new AggregateException(uncertainWrite, ex));
        }
        return bound;
    }

    internal async Task<V8StagedSaveResult> PublishAsync(V8AdmissionPlan plan, string owner,
        V8StagedObjectManifest manifest, CancellationToken ct = default)
    {
        RequireImmutable();
        if (plan is null || !V8StagedObjectManifest.IsValid(manifest) || plan.SaveId != manifest.SaveId
            || plan.CiphertextLengths?.Count != manifest.Chunks.Length
            || plan.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || !V8FileDekRecords.MatchesForStorage(plan.Dek, plan.Scope)
            || manifest.NamedCreateSha256 is not null
            || (plan.OwnerProof is not null && !V8AtomicOwnerProof.IsBound(plan, owner))
            || (plan.NamespaceRecord is not null && !V8AtomicNamedCreate.IsBound(plan, owner)))
            return new(V8DescriptorWriteResult.Invalid, null);

        var immutable = new V8StagedObjectManifest(manifest.SaveId, manifest.Chunks
            .Select(x => x with { Sha256 = x.Sha256.ToArray() }).ToArray());
        var exact = plan with { CiphertextLengths = plan.CiphertextLengths.ToArray(),
            EncryptedMetadata = plan.EncryptedMetadata.ToArray(),
            Dek = plan.Dek with { EncodedEnvelope = plan.Dek.EncodedEnvelope.ToArray() },
            OwnerProof = plan.OwnerProof is { } proof ? V8AtomicOwnerProof.Copy(proof) : null,
            NamespaceRecord = plan.NamespaceRecord is { } name ? V8AtomicNamedCreate.Copy(name) : null };
        var probe = await descriptors.ProbeAdmittedPublicationAsync(admission, exact, owner, immutable, ct);
        if (probe != V8DescriptorWriteResult.Written) return Result(probe, exact.ExpectedGeneration);
        var verified = await VerifiedObjects.ReadbackAsync(storage, exact, immutable, ct);
        return Result(await descriptors.PublishAdmittedAsync(admission, owner, verified, ct),
            exact.ExpectedGeneration);
    }

    // The commit path requires a proof from the actual readback, not a caller-asserted bool.
    // The exclusively owned snapshots are not exposed outside this trusted internal service boundary.
    internal sealed class VerifiedObjects
    {
        internal V8AdmissionPlan Plan { get; }
        internal V8StagedObjectManifest Manifest { get; }

        private VerifiedObjects(V8AdmissionPlan plan, V8StagedObjectManifest manifest)
            => (Plan, Manifest) = (plan, manifest);

        internal static async Task<VerifiedObjects> ReadbackAsync(IStorageProvider storage,
            V8AdmissionPlan plan, V8StagedObjectManifest manifest, CancellationToken ct)
        {
            foreach (var entry in manifest.Chunks)
                _ = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage,
                    manifest.Key(plan.Scope, entry.Ordinal), entry, ct);
            ct.ThrowIfCancellationRequested();
            return new(plan, manifest);
        }
    }

    private void RequireImmutable()
    {
        if (!storage.SupportsImmutableCreate)
            throw new NotSupportedException("Immutable encrypted object staging is not enabled.");
    }

    private static V8StagedSaveResult Result(V8DescriptorWriteResult status, long expectedGeneration)
        => new(status, status is V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten
            ? expectedGeneration + 1 : null);
}
