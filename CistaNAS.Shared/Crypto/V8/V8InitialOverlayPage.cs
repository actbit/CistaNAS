using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V8;

// Unknown-length G1 draft reservation. The signed name is immutable before
// the first temporary body. Its upper bound is a durable charge, not the
// eventual exact canonical stream length. The draft key never reaches the server.
internal sealed record V8InitialOverlayReservation(
    V8PinnedReadScope Target, Guid DraftId, Guid SaveId, long MaxPlainLength,
    V8AuthenticatedNamespaceRecord InitialName)
{
    internal bool HasValidShape => Target is { ContentGeneration: 1, File: { } file }
        && file.DeploymentId != Guid.Empty && file.VolumeId != Guid.Empty && file.FileId != Guid.Empty && file.KeyEpoch > 0
        && DraftId != Guid.Empty && SaveId != Guid.Empty && DraftId != SaveId
        && MaxPlainLength is > 0 and <= V8SequentialSavePreparation.MaxSupportedPlainLength
        && InitialName is not null && new V8SequentialReservation(Target, SaveId, 0,
            V8SequentialSavePreparation.PlainChunkLimit, InitialName).HasValidInitialNameShape;

    internal V8SequentialReservation Freeze(long exactLength)
        => HasValidShape && exactLength >= 0 && exactLength <= MaxPlainLength
            ? new(Target, SaveId, exactLength, V8SequentialSavePreparation.PlainChunkLimit, InitialName)
            : throw new InvalidDataException("The exact frozen initial length exceeds its durable draft bound.");
}

internal sealed record V8InitialOverlayCoordinate(
    V8PinnedReadScope Target, Guid DraftId, Guid SaveId, Guid CandidateId, int Ordinal);
internal sealed record V8InitialOverlayDeclaration(V8InitialOverlayCoordinate Coordinate, string CiphertextSha256);

internal static class V8InitialOverlayPage
{
    internal const int PlainBytes = V8SequentialSavePreparation.PlainChunkLimit;
    internal const int CiphertextBytes = PlainBytes + 12 + 16;
    // Initial unknown-length creation is distinct from delta edits. 8192
    // encrypted one-MiB candidates allow GiB-scale dense creation with bounded
    // dirty RAM and room for repeated page staging. Admission still charges
    // every possible retained candidate and enforces the explicit file limit.
    internal const int MaxRetainedCandidates = 8192;

    internal static bool Valid(V8InitialOverlayCoordinate? c)
        => c?.Target is { ContentGeneration: 1, File: { } file }
            && file.DeploymentId != Guid.Empty && file.VolumeId != Guid.Empty && file.FileId != Guid.Empty && file.KeyEpoch > 0
            && c.DraftId != Guid.Empty && c.SaveId != Guid.Empty && c.CandidateId != Guid.Empty
            && c.DraftId != c.SaveId && c.CandidateId != c.DraftId && c.CandidateId != c.SaveId
            && c.Ordinal is >= 0 and < V8SequentialSavePreparation.MaxSupportedObjects;

    internal static bool Valid(V8InitialOverlayDeclaration? d)
        => d is not null && Valid(d.Coordinate) && d.CiphertextSha256 is { Length: 64 } hash
            && hash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');

    internal static bool Matches(V8InitialOverlayReservation reservation, V8InitialOverlayCoordinate? coordinate)
        => reservation.HasValidShape && Valid(coordinate) && coordinate!.Target == reservation.Target
            && coordinate.DraftId == reservation.DraftId && coordinate.SaveId == reservation.SaveId
            && (long)coordinate.Ordinal * PlainBytes < reservation.MaxPlainLength;

    internal static byte[] Seal(V8InitialOverlayCoordinate coordinate, byte[] page, byte[] temporaryKey)
    {
        if (!Valid(coordinate) || page.Length != PlainBytes || temporaryKey.Length != 32)
            throw new ArgumentException("An exact G1 draft coordinate, full page and temporary key are required.");
        var aad = Statement(coordinate);
        byte[] key = new byte[32], nonce = RandomNumberGenerator.GetBytes(12), body = new byte[CiphertextBytes];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, temporaryKey, key, ReadOnlySpan<byte>.Empty, aad);
            var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(page, key, nonce, aad);
            try
            {
                nonce.CopyTo(body, 0);
                ciphertext.CopyTo(body, 12);
                tag.CopyTo(body, 12 + PlainBytes);
                return body;
            }
            finally { CryptographicOperations.ZeroMemory(ciphertext); }
        }
        catch { CryptographicOperations.ZeroMemory(body); throw; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static byte[] Open(V8InitialOverlayDeclaration expected, byte[] body, byte[] temporaryKey)
    {
        if (!Valid(expected) || body.Length != CiphertextBytes || temporaryKey.Length != 32
            || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(body), Convert.FromHexString(expected.CiphertextSha256)))
            throw new InvalidDataException("The encrypted G1 draft page differs from its exact declaration.");
        var aad = Statement(expected.Coordinate);
        byte[] key = new byte[32], ciphertext = body.AsSpan(12, PlainBytes).ToArray();
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, temporaryKey, key, ReadOnlySpan<byte>.Empty, aad);
            return ChaCha20Poly1305.DecryptStrict(ciphertext, body[(12 + PlainBytes)..], body[..12], key, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private static byte[] Statement(V8InitialOverlayCoordinate c)
    {
        var f = c.Target.File;
        return Encoding.UTF8.GetBytes(FormattableString.Invariant(
            $"CistaNAS/v8/initial-overlay-page/v1/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/{f.KeyEpoch}/1/{c.DraftId:N}/{c.SaveId:N}/{c.CandidateId:N}/{c.Ordinal}/{PlainBytes}"));
    }
}
