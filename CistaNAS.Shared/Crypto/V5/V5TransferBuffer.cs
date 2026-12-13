using System.Net.Http;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V5;

public static class V5TransferBuffer
{
    private const int BudgetUnitBytes = 1024 * 1024;
    private const int MaxTransferReservationBytes = checked(V5Constants.MaxEnvelopeLength * 2);
    private static readonly TransferMemoryBudget MemoryBudget = new(
        checked(((MaxTransferReservationBytes + BudgetUnitBytes - 1) / BudgetUnitBytes) * 2));

    public static async Task<IDisposable> EnterAsync(int bytes, CancellationToken ct)
    {
        if (bytes < 1 || bytes > MaxTransferReservationBytes)
            throw new ArgumentOutOfRangeException(nameof(bytes));

        int units = (bytes + BudgetUnitBytes - 1) / BudgetUnitBytes;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            return await MemoryBudget.ReserveAsync(units, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("v5 転送メモリ予算の取得がタイムアウトしました。");
        }
    }

    public static Task<IDisposable> EnterAsync(CancellationToken ct)
        => EnterAsync(MaxTransferReservationBytes, ct);

    public static async Task<byte[]> ReadAsync(HttpContent content, int? limit, CancellationToken ct)
    {
        int max = Math.Min(limit ?? V5Constants.MaxEnvelopeLength, V5Constants.MaxEnvelopeLength);
        long? length = content.Headers.ContentLength;
        if (max < 1 || length is < 1 || length > max)
            throw new InvalidDataException("Invalid v5 response length.");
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
                            throw new InvalidDataException("Oversized v5 response.");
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
                    if (length.HasValue || used == 0) throw new InvalidDataException("Incomplete v5 response.");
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
