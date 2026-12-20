using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Explicit context from the authenticated V8 volume and catalog, not from the envelope.</summary>
public sealed record V8FileDekContext(Guid DeploymentId, Guid VolumeId, Guid FileId, int KeyEpoch);

/// <summary>Dedicated V8 catalog field. It is never a legacy AES-GCM WrappedFileKey.</summary>
public sealed record V8FileDekRecord(string Format, Guid DeploymentId, Guid VolumeId, Guid FileId,
    int KeyEpoch, byte[] EncodedEnvelope);

public static class V8FileDekRecords
{
    public const string Format = "cista-v8-dek/1";

    public static V8FileDekRecord Wrap(byte[] dek, byte[] groupKey, V8FileDekContext context)
    {
        if (!IsValid(context)) throw new ArgumentException("A current V8 file and key epoch are required.", nameof(context));
        var envelope = V8FileKeyEnvelope.Wrap(dek, groupKey, ScopedVolume(context), context.FileId.ToString("N"),
            context.KeyEpoch);
        return new(Format, context.DeploymentId, context.VolumeId, context.FileId, context.KeyEpoch, envelope);
    }

    /// <summary>Checks scope and public shape without a key. Server-side catalogs must still
    /// authenticate the caller and obtain the expected context from their authoritative state.
    /// This check never proves ciphertext authenticity; the client also needs Unwrap.</summary>
    public static bool MatchesForStorage(V8FileDekRecord? record, V8FileDekContext? expected) =>
        record is not null && IsValid(expected) &&
        string.Equals(record.Format, Format, StringComparison.Ordinal) &&
        record.DeploymentId == expected!.DeploymentId && record.VolumeId == expected.VolumeId &&
        record.FileId == expected.FileId && record.KeyEpoch == expected.KeyEpoch &&
        V8FileKeyEnvelope.HasSupportedShape(record.EncodedEnvelope);

    /// <summary>Authenticates the expected V8 scope and returns a DEK the caller must clear.</summary>
    public static byte[] Unwrap(V8FileDekRecord? record, byte[] groupKey, V8FileDekContext context)
    {
        if (!MatchesForStorage(record, context))
            throw new CryptographicException("Missing, invalid, or mismatched V8 file key record.");
        return V8FileKeyEnvelope.Unwrap(record!.EncodedEnvelope, groupKey, ScopedVolume(context),
            context.FileId.ToString("N"), context.KeyEpoch);
    }

    private static bool IsValid(V8FileDekContext? context) => context is not null &&
        context.DeploymentId != Guid.Empty && context.VolumeId != Guid.Empty &&
        context.FileId != Guid.Empty && context.KeyEpoch > 0;

    // Exactly two canonical 32-hex identifiers with explicit labels; restored servers
    // preserve DeploymentId, while an unrelated deployment cannot relabel a valid wrap.
    private static string ScopedVolume(V8FileDekContext context) =>
        $"deployment:{context.DeploymentId:N}/volume:{context.VolumeId:N}";
}
