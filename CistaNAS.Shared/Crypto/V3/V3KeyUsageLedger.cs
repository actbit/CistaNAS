using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

/// <summary>鍵世代ごとの暗号化回数・量の保守的な上限をプロセス内で追跡する。</summary>
public sealed class V3KeyUsageLedger
{
    private sealed class Usage
    {
        public readonly object Gate = new();
        public long Encryptions;
        public long Bytes;
    }

    private readonly ConcurrentDictionary<string, Usage> _usage = new(StringComparer.Ordinal);

    public void Reserve(string keyId, int plaintextLength)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        var usage = _usage.GetOrAdd(keyId, static _ => new Usage());
        lock (usage.Gate)
        {
            if (usage.Encryptions >= V3Constants.MaxEncryptionsPerKey
                || usage.Bytes > V3Constants.MaxPlaintextBytesPerKey - plaintextLength)
            {
                throw new CryptographicException(
                    $"鍵世代 '{keyId}' の暗号化上限に到達しました。安全な鍵更新が必要です。");
            }
            usage.Encryptions++;
            usage.Bytes += plaintextLength;
        }
    }

    public (long Encryptions, long Bytes) GetUsage(string keyId)
    {
        return _usage.TryGetValue(keyId, out var usage)
            ? (usage.Encryptions, usage.Bytes)
            : (0, 0);
    }

    public void Clear(string keyId) => _usage.TryRemove(keyId, out _);
}
