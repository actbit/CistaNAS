using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Internal named create. Only callers holding the canonical volume write fence can publish.</summary>
internal static class V8AtomicNamedCreate
{
    private const int UnlinkedHeaderLength = 28, LinkedHeaderLength = 60;
    internal const int AnyParentDepth = 3; // New route mode, not an exact depth of three.
    internal static bool IsBound(V8AdmissionPlan plan, string owner)
        => plan.NamespaceRecord is { Mutation: { } m, EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength,
                Signature.Length: 3309, NameLookupToken.Length: 64 } record
            && plan.ExpectedGeneration == 0 && V8AtomicOwnerProof.IsBound(plan, owner)
            && (plan.NameParentDepth switch { null => true, 0 => m.ParentNodeId is null,
                1 or 2 or AnyParentDepth => m.ParentNodeId is not null, _ => false })
            && record.OwnerId == owner && m.DeploymentId == plan.Scope.DeploymentId && m.VolumeId == plan.Scope.VolumeId
            && m.FileId == plan.Scope.FileId && m.KeyEpoch == plan.Scope.KeyEpoch && m.OperationId == plan.SaveId
            && m.NodeRevision == 1 && m.ContentGeneration == 1;

    internal static V8AuthenticatedNamespaceRecord Copy(V8AuthenticatedNamespaceRecord record)
        => record with { EncryptedName = record.EncryptedName.ToArray(), Signature = record.Signature.ToArray() };

    internal static byte[] Digest(V8AuthenticatedNamespaceRecord record)
        => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new NamedCommitment("cista-v8-named-create/1", record)));

    private sealed record NamedCommitment(string Format, V8AuthenticatedNamespaceRecord Record);

    internal static async Task<V8DescriptorWriteResult> CheckAsync(AppDbContext db, V8AdmissionPlan plan,
        string owner, CancellationToken ct)
    {
        if (!IsBound(plan, owner) || plan.NamespaceRecord is not { Mutation: var m } record)
            return V8DescriptorWriteResult.Invalid;
        if (await V8SequentialInitialNameBinding.HasPendingAsync(db, m.DeploymentId, m.VolumeId, ct))
            return V8DescriptorWriteResult.Conflict;
        return await CheckExactNameAsync(db, record, owner, plan.NameParentDepth, ct);
    }

    // Initial streaming accepts a signed new name at the volume root or at an
    // authenticated directory. Keep the ordinary nested-only route unchanged.
    internal static Task<V8DescriptorWriteResult> CheckExactInitialStreamNameAsync(AppDbContext db,
        V8AuthenticatedNamespaceRecord record, string owner, CancellationToken ct)
        => CheckExactNameAsync(db, record, owner,
            record.Mutation.ParentNodeId is null ? 0 : AnyParentDepth, ct);

    // Also used before the initial sequential file proof exists: independently
    // verify enrollment, exact signed name, live parent and namespace collision.
    internal static async Task<V8DescriptorWriteResult> CheckExactNameAsync(AppDbContext db,
        V8AuthenticatedNamespaceRecord record, string owner, int? parentDepth, CancellationToken ct)
    {
        var m = record.Mutation;
        var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == m.DeploymentId && x.UserId == owner, ct);
        if (identity is null) return V8DescriptorWriteResult.Invalid;
        var card = new V8ContactIdentityCard(identity.DeploymentId, identity.UserId,
            identity.SigningPublicKey, identity.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
                identity.EnrollmentSignature), m.DeploymentId, owner)
            || !V8NamespaceRecords.Verify(m, new(owner, identity.Fingerprint), card, record))
            return V8DescriptorWriteResult.Invalid;

        var names = db.Set<V8NamespaceNodeRecord>().AsNoTracking()
            .Where(n => n.DeploymentId == m.DeploymentId && n.VolumeId == m.VolumeId);
        // No namespace epoch migration yet; mixing epochs would bypass sibling token uniqueness.
        if (await names.AnyAsync(n => n.KeyEpoch != m.KeyEpoch, ct))
            return V8DescriptorWriteResult.Conflict;
        if (parentDepth == AnyParentDepth)
        {
            if (!await V8DirectoryParentChain.VerifyAsync(db, m, card, ct)) return V8DescriptorWriteResult.Conflict;
        }
        else if (m.ParentNodeId is { } parent)
        {
            var row = await names.SingleOrDefaultAsync(n => n.NodeId == parent && n.FileId == null
                && n.NodeRevision == 1, ct);
            if (row is null || (row.ParentNodeId ?? Guid.Empty) != row.ParentCollisionKey
                || Unpack(row, owner) is not { Mutation: { ContentGeneration: 0 } dir } directory
                || !V8NamespaceRecords.Verify(dir, new(owner, card.Fingerprint), card, directory))
                return V8DescriptorWriteResult.Conflict;
            if (parentDepth == 2)
            {
                if (dir.ParentNodeId is not { } ancestor || dir.OperationId != dir.NodeId)
                    return V8DescriptorWriteResult.Conflict;
                var root = await names.SingleOrDefaultAsync(n => n.NodeId == ancestor && n.FileId == null
                    && n.NodeRevision == 1 && n.ParentNodeId == null && n.ParentCollisionKey == Guid.Empty, ct);
                if (root is null || Unpack(root, owner) is not { Mutation: { ContentGeneration: 0 } origin } signedRoot
                    || origin.OperationId != origin.NodeId
                    || !V8NamespaceRecords.Verify(origin, new(owner, card.Fingerprint), card, signedRoot))
                    return V8DescriptorWriteResult.Conflict;
            }
            else if (dir.ParentNodeId is not null) return V8DescriptorWriteResult.Conflict;
        }
        Guid collisionParent = m.ParentNodeId ?? Guid.Empty;
        if (await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == m.DeploymentId
            && r.VolumeId == m.VolumeId && r.NodeId == m.NodeId, ct)
            || await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == m.DeploymentId
                && r.VolumeId == m.VolumeId && r.NodeId == m.NodeId, ct))
            return V8DescriptorWriteResult.Conflict;
        if (await names.AnyAsync(n => n.NodeId == m.NodeId || n.FileId == m.FileId
            || n.ParentCollisionKey == collisionParent && n.NameLookupToken == record.NameLookupToken, ct)
            || await names.CountAsync(ct) >= V8NamespaceProjection.MaxEntries
            // A deleted name still retains its descriptor and ciphertext. Do not let the
            // next file make a previously valid stopped backup impossible to verify.
            || await db.Set<V8FileDescriptorRecord>().AsNoTracking().CountAsync(f =>
                f.DeploymentId == m.DeploymentId && f.VolumeId == m.VolumeId, ct) >= V8PairedSnapshotVerifier.MaxFiles)
            return V8DescriptorWriteResult.Conflict;
        return V8DescriptorWriteResult.Written;
    }

    // Existing opaque EncryptedName column carries a versioned storage frame with the
    // mutation-time generation and operation ID. It does not hold a decrypted name.
    internal static byte[] Pack(V8AuthenticatedNamespaceRecord record)
    {
        bool linked = record.Mutation.PreviousNameSha256 is not null;
        int headerLength = linked ? LinkedHeaderLength : UnlinkedHeaderLength;
        byte[] frame = new byte[headerLength + record.EncryptedName.Length];
        (record.Mutation.IsReplacement ? "C8M\x03"u8 : linked ? "C8M\x02"u8 : "C8M\x01"u8).CopyTo(frame);
        BinaryPrimitives.WriteInt64BigEndian(frame.AsSpan(4, 8), record.Mutation.ContentGeneration);
        record.Mutation.OperationId.TryWriteBytes(frame.AsSpan(12, 16), true, out _);
        if (linked) Convert.FromHexString(record.Mutation.PreviousNameSha256!).CopyTo(frame, 28);
        record.EncryptedName.CopyTo(frame, headerLength);
        return frame;
    }

    internal static V8AuthenticatedNamespaceRecord? Unpack(V8NamespaceNodeRecord row, string owner)
    {
        if (row.EncryptedName is not { Length: >= UnlinkedHeaderLength + V8NamespaceRecords.MinEncryptedNameLength
                and <= LinkedHeaderLength + V8NamespaceRecords.MaxEncryptedNameLength } frame) return null;
        bool replacement = frame.AsSpan().StartsWith("C8M\x03"u8);
        bool linked = replacement || frame.AsSpan().StartsWith("C8M\x02"u8);
        int headerLength = linked ? LinkedHeaderLength : UnlinkedHeaderLength;
        if (frame.Length - headerLength is < V8NamespaceRecords.MinEncryptedNameLength or > V8NamespaceRecords.MaxEncryptedNameLength
            || (linked ? row.NodeRevision < 2 : !frame.AsSpan().StartsWith("C8M\x01"u8))) return null;
        var mutation = new V8NamespaceMutation(row.DeploymentId, row.VolumeId, row.NodeId,
            row.ParentNodeId, row.FileId, row.KeyEpoch, row.NodeRevision,
            BinaryPrimitives.ReadInt64BigEndian(frame.AsSpan(4, 8)), new Guid(frame.AsSpan(12, 16), true),
            linked ? Convert.ToHexString(frame.AsSpan(28, 32)) : null, replacement);
        return new(mutation, owner, row.NameLookupToken, frame[headerLength..], row.OwnerNameSignature.ToArray());
    }

    internal static Task<int> InsertAsync(AppDbContext db, V8AuthenticatedNamespaceRecord record, CancellationToken ct)
    {
        var m = record.Mutation;
        return db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "V8NamespaceNodes" ("DeploymentId", "VolumeId", "NodeId", "ParentNodeId",
                "ParentCollisionKey", "FileId", "KeyEpoch", "NodeRevision", "NameLookupToken",
                "EncryptedName", "OwnerNameSignature")
            VALUES ({m.DeploymentId}, {m.VolumeId}, {m.NodeId}, {m.ParentNodeId},
                {m.ParentNodeId ?? Guid.Empty}, {m.FileId}, {m.KeyEpoch}, {m.NodeRevision},
                {record.NameLookupToken}, {Pack(record)}, {record.Signature})
            """, ct);
    }
}
