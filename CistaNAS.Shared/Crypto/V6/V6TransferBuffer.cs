using System.Net.Http;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V6;

public static class V6TransferBuffer
{
    private static readonly SemaphoreSlim Slots = new(2, 2);
    private sealed class Slot : IDisposable
    {
        public void Dispose() => Slots.Release();
    }

    public static async Task<IDisposable> EnterAsync(CancellationToken ct)
    {
        if (!await Slots.WaitAsync(TimeSpan.FromSeconds(15), ct))
            throw new TimeoutException("v6 転送枠の取得がタイムアウトしました。");
        return new Slot();
    }

    public static async Task<byte[]> ReadAsync(HttpContent content, int? limit, CancellationToken ct)
    {
        int max = Math.Min(limit ?? V6Constants.MaxEnvelopeLength, V6Constants.MaxEnvelopeLength);
        long? length = content.Headers.ContentLength;
        if (max < 1 || length is < 1 || length > max)
            throw new InvalidDataException("Invalid v6 response length.");
        using var stream = await content.ReadAsStreamAsync(ct);
        byte[] bytes = new byte[length is long size ? (int)size : Math.Min(max, 65536)];
        int used = 0;
        try
        {
            while (true)
            {
                if (used == bytes.Length)
                {
                    if (length.HasValue || used == max)
                    {
                        if (await stream.ReadAsync(new byte[1], ct) != 0)
                            throw new InvalidDataException("Oversized v6 response.");
                        return bytes;
                    }
                    byte[] more = new byte[Math.Min(max, used * 2)];
                    bytes.CopyTo(more, 0);
                    CryptographicOperations.ZeroMemory(bytes);
                    bytes = more;
                }
                int count = await stream.ReadAsync(bytes.AsMemory(used), ct);
                if (count == 0)
                {
                    if (length.HasValue || used == 0) throw new InvalidDataException("Incomplete v6 response.");
                    byte[] trimmed = bytes[..used];
                    CryptographicOperations.ZeroMemory(bytes);
                    return trimmed;
                }
                used += count;
            }
        }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }
}

