using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8SaveOperationIntent(V8FileDekContext Scope, string Owner, long ExpectedGeneration,
    Guid SaveId, byte[] Sha256)
{
    internal static V8SaveOperationIntent Create(V8FileDekContext scope, string owner,
        long expectedGeneration, byte[] encryptedMetadata, V8FileDekRecord dek, V8StagedObjectManifest manifest, byte[]? ownerSignature = null)
    {
        // Fixed typed serialization, not client-supplied JSON. Binary fields are base64 values;
        // object order is explicit and includes exact lengths/digests, full opaque DEK and metadata.
        var bytes = ownerSignature is null
            ? JsonSerializer.SerializeToUtf8Bytes(new IntentV1("cista-v8-save/1", scope, owner,
                expectedGeneration, encryptedMetadata, dek, manifest))
            : JsonSerializer.SerializeToUtf8Bytes(new IntentV2("cista-v8-save/2", scope, owner,
                expectedGeneration, encryptedMetadata, dek, manifest, ownerSignature));
        return new(scope, owner, expectedGeneration, manifest.SaveId, SHA256.HashData(bytes));
    }

    private sealed record IntentV1(string Format, V8FileDekContext Scope, string Owner,
        long ExpectedGeneration, byte[] EncryptedMetadata, V8FileDekRecord Dek, V8StagedObjectManifest Manifest);
    private sealed record IntentV2(string Format, V8FileDekContext Scope, string Owner,
        long ExpectedGeneration, byte[] EncryptedMetadata, V8FileDekRecord Dek, V8StagedObjectManifest Manifest,
        byte[] OwnerSignature);
}
