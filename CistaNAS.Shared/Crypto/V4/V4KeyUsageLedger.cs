using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V4;

/// <summary>鍵世代ごとの暗号化回数・量の保守的な上限をプロセス内で追跡する。</summary>
public sealed class V4KeyUsageLedger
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
            if (usage.Encryptions >= V4Constants.MaxEncryptionsPerKey
                || usage.Bytes > V4Constants.MaxPlaintextBytesPerKey - plaintextLength)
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
        if (!_usage.TryGetValue(keyId, out var usage)) return (0, 0);
        lock (usage.Gate)
            return (usage.Encryptions, usage.Bytes);
    }

    public void Clear(string keyId) => _usage.TryRemove(keyId, out _);

    /// <summary>暗号化処理が失敗したときに、予約済み使用量を戻す。</summary>
    public void Release(string keyId, int plaintextLength)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        if (!_usage.TryGetValue(keyId, out Usage? usage)) return;
        lock (usage.Gate)
        {
            usage.Encryptions = Math.Max(0, usage.Encryptions - 1);
            usage.Bytes = Math.Max(0, usage.Bytes - plaintextLength);
            if (usage.Encryptions == 0 && usage.Bytes == 0)
                _usage.TryRemove(new KeyValuePair<string, Usage>(keyId, usage));
        }
    }
}
