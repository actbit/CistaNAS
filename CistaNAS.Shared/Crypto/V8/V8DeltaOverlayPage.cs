using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V8;

// Temporary encrypted dirty page. This is not a committed data object or
// public read descriptor. Its own key domain binds the exact save/candidate,
// so a page from another ordinal, file, generation or save cannot be opened.
internal sealed record V8DeltaOverlayCoordinate(V8PinnedReadScope Target, Guid BaselineSaveId,
    Guid SaveId, Guid CandidateId, int Ordinal);
internal sealed record V8DeltaOverlayDeclaration(V8DeltaOverlayCoordinate Coordinate, string CiphertextSha256);

internal static class V8DeltaOverlayPage
{
    internal const int PlainBytes = V8DeltaSavePreparation.ChunkBytes;
    internal const int CiphertextBytes = PlainBytes + 12 + 16;
    internal const int MaxRetainedCandidates = 128;

    internal static bool Valid(V8DeltaOverlayCoordinate? c)
        => c?.Target is { ContentGeneration: >= 3 and <= V8DeltaSavePreparation.MaxGeneration, File: { } f }
            && f.DeploymentId != Guid.Empty && f.VolumeId != Guid.Empty && f.FileId != Guid.Empty && f.KeyEpoch > 0
            && c.BaselineSaveId != Guid.Empty && c.SaveId != Guid.Empty && c.CandidateId != Guid.Empty
            && c.SaveId != c.BaselineSaveId && c.CandidateId != c.SaveId && c.CandidateId != c.BaselineSaveId
            && c.Ordinal is >= 0 and < V8DeltaSavePreparation.MaxSupportedChunks;

    internal static bool Valid(V8DeltaOverlayDeclaration? d)
        => d is not null && Valid(d.Coordinate) && d.CiphertextSha256 is { Length: 64 } hash
            && hash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');

    internal static byte[] Seal(V8DeltaOverlayCoordinate coordinate, byte[] page, byte[] fileDek)
    {
        if (!Valid(coordinate) || page.Length != PlainBytes || fileDek.Length != 32)
            throw new ArgumentException("The exact temporary page coordinate and file key are required.");
        var aad = Statement(coordinate);
        byte[] key = new byte[32];
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] body = new byte[CiphertextBytes];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, fileDek, key, ReadOnlySpan<byte>.Empty, aad);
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

    internal static byte[] Open(V8DeltaOverlayDeclaration expected, byte[] body, byte[] fileDek)
    {
        if (!Valid(expected) || body.Length != CiphertextBytes || fileDek.Length != 32
            || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(body), Convert.FromHexString(expected.CiphertextSha256)))
            throw new InvalidDataException("The temporary page did not match its exact declaration.");
        var aad = Statement(expected.Coordinate);
        byte[] key = new byte[32];
        byte[] ciphertext = body.AsSpan(12, PlainBytes).ToArray();
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, fileDek, key, ReadOnlySpan<byte>.Empty, aad);
            return ChaCha20Poly1305.DecryptStrict(ciphertext, body[(12 + PlainBytes)..], body[..12], key, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private static byte[] Statement(V8DeltaOverlayCoordinate c)
    {
        var f = c.Target.File;
        return Encoding.UTF8.GetBytes(FormattableString.Invariant(
            $"CistaNAS/v8/delta-overlay-page/v1/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/{f.KeyEpoch}/{c.Target.ContentGeneration}/{c.BaselineSaveId:N}/{c.SaveId:N}/{c.CandidateId:N}/{c.Ordinal}/{PlainBytes}"));
    }
}
