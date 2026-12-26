using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;

namespace CistaNAS.Web.Services.V8;

/// <summary>Checks the sole supported rename transition against its two exact owner-signed frames.</summary>
internal static class V8RootRenameReadProof
{
    internal static V8AuthenticatedNamespaceRecord? Verify(V8AuthenticatedNamespaceRecord current,
        V8NamespaceRenameReceiptRecord receipt, V8ContactIdentityCard owner, long currentGeneration)
    {
        if (receipt is not { PreviousAuthenticatedName.Length: > 0 and <= 8192,
                NewAuthenticatedName.Length: > 0 and <= 8192 }
            || current.Mutation is not { } renamed || renamed.DeploymentId != receipt.DeploymentId
            || renamed.VolumeId != receipt.VolumeId || renamed.KeyEpoch != receipt.KeyEpoch
            || renamed.NodeId != receipt.NodeId || renamed.OperationId != receipt.OperationId
            || renamed.NodeRevision != 2 || receipt.NodeRevision != 2 || renamed.FileId is not { } file
            || renamed.ParentNodeId is not null || renamed.ContentGeneration != receipt.ObservedContentGeneration
            || renamed.ContentGeneration < 1 || renamed.ContentGeneration > currentGeneration
            || current.OwnerId != owner.UserId)
            return null;

        V8AuthenticatedNamespaceRecord? previous;
        try { previous = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(receipt.PreviousAuthenticatedName); }
        catch (JsonException) { return null; }
        if (previous?.Mutation is not { } first || first.NodeRevision != 1 || first.ContentGeneration != 1
            || first.OperationId == renamed.OperationId || first.FileId != file || first.NodeId != renamed.NodeId
            || first.DeploymentId != renamed.DeploymentId || first.VolumeId != renamed.VolumeId
            || first.KeyEpoch != renamed.KeyEpoch || first.ParentNodeId is not null
            || previous.NameLookupToken == current.NameLookupToken || previous.OwnerId != owner.UserId
            || !JsonSerializer.SerializeToUtf8Bytes(previous).AsSpan().SequenceEqual(receipt.PreviousAuthenticatedName)
            || !JsonSerializer.SerializeToUtf8Bytes(current).AsSpan().SequenceEqual(receipt.NewAuthenticatedName))
            return null;
        var pin = new V8SlotSignerPin(owner.UserId, owner.Fingerprint);
        return V8NamespaceRecords.Verify(first, pin, owner, previous)
            && V8NamespaceRecords.Verify(renamed, pin, owner, current)
            && (renamed.PreviousNameSha256 is null || renamed.PreviousNameSha256 == V8NamespaceRecords.PreviousNameDigest(previous))
            ? previous : null;
    }
}
