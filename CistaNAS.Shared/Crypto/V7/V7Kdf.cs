using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V7;

internal static class V7Kdf
{
    public static byte[] HkdfExtractSha512(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> inputKeyMaterial)
    {
        byte[] effectiveSalt = salt.IsEmpty ? new byte[64] : salt.ToArray();
        try { return HMACSHA512.HashData(effectiveSalt, inputKeyMaterial); }
        finally { CryptographicOperations.ZeroMemory(effectiveSalt); }
    }

    public static byte[] HkdfExpandSha512(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int outputLength)
    {
        if (prk.IsEmpty) throw new ArgumentException("PRK が空です。", nameof(prk));
        if (outputLength is < 1 or > 255 * 64) throw new ArgumentOutOfRangeException(nameof(outputLength));
        byte[] prkBytes = prk.ToArray();
        byte[] infoBytes = info.ToArray();
        byte[] result = new byte[outputLength];
        byte[] previous = [];
        try
        {
            int offset = 0;
            for (byte counter = 1; offset < outputLength; counter++)
            {
                byte[] input = new byte[previous.Length + infoBytes.Length + 1];
                previous.CopyTo(input, 0);
                infoBytes.CopyTo(input, previous.Length);
                input[^1] = counter;
                byte[] next = HMACSHA512.HashData(prkBytes, input);
                CryptographicOperations.ZeroMemory(input);
                if (previous.Length > 0) CryptographicOperations.ZeroMemory(previous);
                previous = next;
                int copyLength = Math.Min(previous.Length, outputLength - offset);
                previous.AsSpan(0, copyLength).CopyTo(result.AsSpan(offset));
                offset += copyLength;
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prkBytes);
            CryptographicOperations.ZeroMemory(infoBytes);
            if (previous.Length > 0) CryptographicOperations.ZeroMemory(previous);
        }
    }
}
