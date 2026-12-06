using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V3;
using CistaNAS.Web.Configuration;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V3;

public sealed record V3UnlockSessionInfo(
    string SessionId,
    string UserId,
    string VolumeId,
    int ServerKeyEpoch,
    DateTimeOffset ExpiresAt);

/// <summary>
/// ServerUnlockKey をセッション単位で一時的に解錠するサービス。
/// ServerUnlockKey は受信中だけ使用し、ServerVolumeKey はセッション終了・失効時にゼロ化する。
/// </summary>
public sealed class V3ServerUnlockService : IDisposable
{
    private sealed class UnlockSession : IDisposable
    {
        public required string SessionId { get; init; }
        public required string UserId { get; init; }
        public required string VolumeId { get; init; }
        public required int ServerKeyEpoch { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public required byte[] ServerVolumeKey { get; init; }
        public readonly object Gate = new();
        public bool Revoked { get; private set; }

        public void Dispose()
        {
            lock (Gate)
            {
                Revoked = true;
                CryptographicOperations.ZeroMemory(ServerVolumeKey);
            }
        }
    }

    private readonly V3KeyStore _keyStore;
    private readonly IOptionsMonitor<CistaNasOptions> _options;
    private readonly ConcurrentDictionary<string, UnlockSession> _sessions = new(StringComparer.Ordinal);

    public V3ServerUnlockService(V3KeyStore keyStore, IOptionsMonitor<CistaNasOptions> options)
    {
        _keyStore = keyStore;
        _options = options;
    }

    public static string NewSessionId()
        => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public async Task<V3UnlockSessionInfo> UnlockAsync(
        string sessionId, string userId, string volumeId, byte[] serverUnlockKey,
        CancellationToken ct = default)
    {
        try
        {
            ValidateSessionInput(sessionId, userId, volumeId, serverUnlockKey);
            CleanupExpired();

            V3VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
                ?? throw new InvalidOperationException("v3 ボリュームが見つかりません。");
            if (!volume.UserWrappedServerKeys.TryGetValue(userId, out V3KeyEnvelope? wrapped))
                throw new UnauthorizedAccessException("このユーザーのサーバー鍵ラップがありません。");

            using V3UserCryptoState? user = await _keyStore.LoadUserAsync(userId, ct);
            if (user is null)
                throw new UnauthorizedAccessException("v3 ユーザー暗号レコードが見つかりません。");
            if (!string.Equals(user.Record.InstanceId, volume.InstanceId, StringComparison.Ordinal))
                throw new InvalidDataException("v3 インスタンス識別子が一致しません。");

            byte[] serverVolumeKey = ServerKeyEnvelope.UnwrapServerVolumeKey(
                wrapped, serverUnlockKey, user.ServerUserSecret,
                volume.InstanceId, userId, volumeId, volume.ServerKeyEpoch);
            try
            {
                var newSession = new UnlockSession
                {
                    SessionId = sessionId,
                    UserId = userId,
                    VolumeId = volumeId,
                    ServerKeyEpoch = volume.ServerKeyEpoch,
                    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(_options.CurrentValue.V3.UnlockSessionMinutes),
                    ServerVolumeKey = serverVolumeKey,
                };

                if (_sessions.TryRemove(sessionId, out UnlockSession? old))
                    old.Dispose();
                _sessions[sessionId] = newSession;
                return new V3UnlockSessionInfo(sessionId, userId, volumeId,
                    newSession.ServerKeyEpoch, newSession.ExpiresAt);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(serverVolumeKey);
                throw;
            }
        }
        finally
        {
            if (serverUnlockKey is not null)
                CryptographicOperations.ZeroMemory(serverUnlockKey);
        }
    }

    public async Task<byte[]> DeriveServerFileDekAsync(
        string sessionId, string userId, string volumeId, string fileId,
        int fileKeyGeneration, CancellationToken ct = default)
    {
        CleanupExpired();
        if (!_sessions.TryGetValue(sessionId, out UnlockSession? session))
            throw new UnauthorizedAccessException("サーバー解錠セッションがありません。");

        lock (session.Gate)
        {
            if (session.Revoked || session.ExpiresAt <= DateTimeOffset.UtcNow
                || !string.Equals(session.UserId, userId, StringComparison.Ordinal)
                || !string.Equals(session.VolumeId, volumeId, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("サーバー解錠セッションが無効です。");
        }

        V3VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v3 ボリュームが見つかりません。");
        if (volume.ServerKeyEpoch != session.ServerKeyEpoch)
            throw new InvalidOperationException("v3 サーバー鍵世代が更新されています。再解錠が必要です。");
        if (!volume.UserWrappedServerKeys.ContainsKey(userId))
            throw new UnauthorizedAccessException("v3 ボリュームへのアクセス権がありません。");

        lock (session.Gate)
        {
            if (session.Revoked || session.ExpiresAt <= DateTimeOffset.UtcNow)
                throw new UnauthorizedAccessException("サーバー解錠セッションが無効です。");
            return ServerKeyEnvelope.DeriveServerFileDek(
                session.ServerVolumeKey, volume.InstanceId, volumeId,
                fileId, session.ServerKeyEpoch, fileKeyGeneration);
        }
    }

    public bool Lock(string sessionId, string userId)
    {
        if (!_sessions.TryGetValue(sessionId, out UnlockSession? session)) return false;
        if (!string.Equals(session.UserId, userId, StringComparison.Ordinal)) return false;
        if (_sessions.TryRemove(sessionId, out UnlockSession? removed))
        {
            removed.Dispose();
            return true;
        }
        return false;
    }

    public int LockAllForUser(string userId)
    {
        int count = 0;
        foreach (var pair in _sessions)
        {
            if (!string.Equals(pair.Value.UserId, userId, StringComparison.Ordinal)) continue;
            if (_sessions.TryRemove(pair.Key, out UnlockSession? removed))
            {
                removed.Dispose();
                count++;
            }
        }
        return count;
    }

    public int LockAllForVolume(string volumeId)
    {
        int count = 0;
        foreach (var pair in _sessions)
        {
            if (!string.Equals(pair.Value.VolumeId, volumeId, StringComparison.Ordinal)) continue;
            if (_sessions.TryRemove(pair.Key, out UnlockSession? removed))
            {
                removed.Dispose();
                count++;
            }
        }
        return count;
    }

    public int LockAllForUserAndVolume(string userId, string volumeId)
    {
        int count = 0;
        foreach (var pair in _sessions)
        {
            if (!string.Equals(pair.Value.UserId, userId, StringComparison.Ordinal)
                || !string.Equals(pair.Value.VolumeId, volumeId, StringComparison.Ordinal))
                continue;
            if (_sessions.TryRemove(pair.Key, out UnlockSession? removed))
            {
                removed.Dispose();
                count++;
            }
        }
        return count;
    }

    public async Task<V3KeyEnvelope> WrapServerVolumeKeyForUserAsync(
        string sessionId, string requesterUserId, string volumeId,
        string targetUserId, byte[] targetServerUnlockKey, CancellationToken ct = default)
    {
        try
        {
            ValidateSessionInput(sessionId, requesterUserId, volumeId, targetServerUnlockKey);
            ArgumentException.ThrowIfNullOrEmpty(targetUserId);
            CleanupExpired();
            if (!_sessions.TryGetValue(sessionId, out UnlockSession? session)
                || !string.Equals(session.UserId, requesterUserId, StringComparison.Ordinal)
                || !string.Equals(session.VolumeId, volumeId, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("サーバー解錠セッションが無効です。");

            V3VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
                ?? throw new InvalidOperationException("v3 ボリュームが見つかりません。");
            if (volume.ServerKeyEpoch != session.ServerKeyEpoch
                || !volume.UserWrappedServerKeys.ContainsKey(requesterUserId))
                throw new InvalidOperationException("v3 サーバー鍵世代または認可状態が一致しません。");
            using V3UserCryptoState? target = await _keyStore.LoadUserAsync(targetUserId, ct);
            if (target is null)
                throw new InvalidOperationException("対象ユーザーの v3 暗号レコードがありません。");

            lock (session.Gate)
            {
                if (session.Revoked || session.ExpiresAt <= DateTimeOffset.UtcNow)
                    throw new UnauthorizedAccessException("サーバー解錠セッションが無効です。");
                return ServerKeyEnvelope.WrapServerVolumeKey(
                    session.ServerVolumeKey, targetServerUnlockKey, target.ServerUserSecret,
                    volume.InstanceId, targetUserId, volumeId, volume.ServerKeyEpoch);
            }
        }
        finally
        {
            if (targetServerUnlockKey is not null)
                CryptographicOperations.ZeroMemory(targetServerUnlockKey);
        }
    }

    public bool IsUnlocked(string sessionId, string userId, string volumeId)
    {
        CleanupExpired();
        if (!_sessions.TryGetValue(sessionId, out UnlockSession? session)) return false;
        lock (session.Gate)
        {
            return !session.Revoked
                && session.ExpiresAt > DateTimeOffset.UtcNow
                && string.Equals(session.UserId, userId, StringComparison.Ordinal)
                && string.Equals(session.VolumeId, volumeId, StringComparison.Ordinal);
        }
    }

    public void Dispose()
    {
        foreach (var key in _sessions.Keys)
            if (_sessions.TryRemove(key, out UnlockSession? session)) session.Dispose();
    }

    private void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var pair in _sessions)
        {
            if (pair.Value.ExpiresAt <= now && _sessions.TryRemove(pair.Key, out UnlockSession? expired))
                expired.Dispose();
        }
    }

    private static void ValidateSessionInput(string sessionId, string userId, string volumeId, byte[] serverUnlockKey)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || sessionId.Length > 256)
            throw new ArgumentException("解錠セッション識別子が不正です。", nameof(sessionId));
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentException.ThrowIfNullOrEmpty(volumeId);
        V3Constants.ValidateKey(serverUnlockKey, nameof(serverUnlockKey));
    }
}
