using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Web.Volume;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Web.Services;

/// <summary>
/// 招待URL経由のECDH鍵交換を管理する Singleton Service。
/// 招待データは in-memory で保持（サーバー再起動で消滅）。
/// 期限切れ招待を定期的にクリーンアップする。
/// </summary>
public sealed class InvitationService : BackgroundService
{
    private const int MaxUsernameLength = 128;
    private const int LegacyFieldLimit = 512;
    private const int TagSize = 16;
    internal const int MaxEncryptedPublicKeyLength = ((V7IdentityKey.PublicKeySize + TagSize + 2) / 3) * 4;

    private static bool IsSupportedKeySize(string value)
    {
        // Preserve legacy invitation data. Larger envelopes must match a supported KEM key.
        if (value.Length <= LegacyFieldLimit) return true;
        if (value.Length > MaxEncryptedPublicKeyLength) return false;
        int size = value.Length == MaxEncryptedPublicKeyLength
            ? V7IdentityKey.PublicKeySize : MlKemIdentityKey.PublicKeySize;
        int bytes = size + TagSize;
        return value.Length == ((bytes + 2) / 3) * 4
            && Convert.TryFromBase64String(value, new byte[bytes], out int written)
            && written == bytes;
    }
    private readonly ConcurrentDictionary<string, InvitationRecord> _invitations = new();

    /// <summary>招待の有効期限。デフォルト 24 時間。</summary>
    private static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);

    /// <summary>クリーンアップ間隔。デフォルト 5 分。</summary>
    private static readonly TimeSpan CleanupInterval = TimeSpan.FromMinutes(5);

    public InvitationRecord Create(string inviterUsername, string targetUsername,
        VolumeHeader.UserWrappedKey? groupVolumeWrappedKey = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(inviterUsername);
        ArgumentException.ThrowIfNullOrEmpty(targetUsername);
        if (inviterUsername.Length > MaxUsernameLength || targetUsername.Length > MaxUsernameLength)
            throw new InvalidOperationException("招待先または招待元のユーザー名が長すぎます。");
        if (string.Equals(inviterUsername, targetUsername, StringComparison.Ordinal))
            throw new InvalidOperationException("自分自身を招待することはできません。");

        string id = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var record = new InvitationRecord
        {
            InvitationId = id,
            InviterUsername = inviterUsername,
            TargetUsername = targetUsername,
            CreatedAt = DateTimeOffset.UtcNow,
            GroupVolumeWrappedKey = groupVolumeWrappedKey,
        };
        _invitations[id] = record;
        return record;
    }

    public InvitationRecord? Find(string invitationId)
    {
        string id = invitationId.ToLowerInvariant();
        _invitations.TryGetValue(id, out var record);
        if (record is not null && IsExpired(record))
        {
            _invitations.TryRemove(id, out _);
            return null;
        }
        return record;
    }

    private static bool IsExpired(InvitationRecord record)
        => record.CreatedAt <= DateTimeOffset.UtcNow - MaxAge;

    /// <summary>招待の受諾データを保存（1 回限り）。再利用を防止。</summary>
    public void SetAcceptedData(string invitationId, string encryptedPublicKey, string nonce)
    {
        ArgumentException.ThrowIfNullOrEmpty(invitationId);
        ArgumentException.ThrowIfNullOrEmpty(encryptedPublicKey);
        ArgumentException.ThrowIfNullOrEmpty(nonce);
        if (!IsSupportedKeySize(encryptedPublicKey) || nonce.Length > LegacyFieldLimit)
            throw new InvalidOperationException("招待の受諾データが大きすぎます。");
        if (!_invitations.TryGetValue(invitationId.ToLowerInvariant(), out var record))
            throw new InvalidOperationException("招待が見つかりません。");
        lock (record)
        {
            // Find と受諾の間に期限を迎えても、期限切れ招待は使用させない。
            if (IsExpired(record))
            {
                _invitations.TryRemove(invitationId.ToLowerInvariant(), out _);
                throw new InvalidOperationException("招待の有効期限が切れています。");
            }
            if (record.AcceptedAt.HasValue)
                throw new InvalidOperationException("この招待は既に使用されています。");
            record.EncryptedPublicKey = encryptedPublicKey;
            record.Nonce = nonce;
            record.AcceptedAt = DateTimeOffset.UtcNow;
        }
    }

    /// <summary>招待を削除（受諾完了後）。</summary>
    public void Remove(string invitationId) => _invitations.TryRemove(invitationId.ToLowerInvariant(), out _);

    /// <summary>期限切れ招待を一括削除。</summary>
    public void Cleanup(TimeSpan maxAge)
    {
        var cutoff = DateTimeOffset.UtcNow - maxAge;
        foreach (var kvp in _invitations.ToList())
        {
            if (kvp.Value.CreatedAt < cutoff)
                _invitations.TryRemove(kvp.Key, out _);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(CleanupInterval, stoppingToken);
            Cleanup(MaxAge);
        }
    }
}

public sealed class InvitationRecord
{
    public required string InvitationId { get; set; }
    public required string InviterUsername { get; set; }
    public required string TargetUsername { get; set; }
    public required DateTimeOffset CreatedAt { get; set; }

    /// <summary>招待秘密鍵由来の鍵で暗号化された対象ユーザーの公開鍵。</summary>
    public string? EncryptedPublicKey { get; set; }

    /// <summary>暗号化時の nonce。</summary>
    public string? Nonce { get; set; }

    public DateTimeOffset? AcceptedAt { get; set; }

    /// <summary>セキュアモードのグループボリューム鍵（招待秘密鍵で暗号化済み）。</summary>
    public VolumeHeader.UserWrappedKey? GroupVolumeWrappedKey { get; set; }
}
