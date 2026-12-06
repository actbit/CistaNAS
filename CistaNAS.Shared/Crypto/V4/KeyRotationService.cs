namespace CistaNAS.Shared.Crypto.V4;

/// <summary>v4 の鍵世代更新を原子的に準備する純粋ロジック。</summary>
public static class KeyRotationService
{
    public static V4KeyEnvelope RewrapClientFileDek(
        V4KeyEnvelope oldEnvelope,
        ReadOnlySpan<byte> oldE2eeVolumeKey,
        ReadOnlySpan<byte> newE2eeVolumeKey,
        string instanceId, string userId, string volumeId, string fileId,
        int oldE2eeKeyEpoch, int newE2eeKeyEpoch, int fileKeyGeneration)
    {
        byte[] dek = ClientKeyEnvelope.UnwrapClientFileDek(oldEnvelope, oldE2eeVolumeKey,
            instanceId, userId, volumeId, fileId, oldE2eeKeyEpoch, fileKeyGeneration);
        try
        {
            return ClientKeyEnvelope.WrapClientFileDek(newE2eeVolumeKey, dek,
                instanceId, userId, volumeId, fileId, newE2eeKeyEpoch, fileKeyGeneration);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(dek);
        }
    }

    public static V4VolumeCryptoRecord RotateServerVolumeKey(
        V4VolumeCryptoRecord current,
        ReadOnlySpan<byte> newServerVolumeKey,
        IReadOnlyDictionary<string, (byte[] ServerUnlockKey, byte[] ServerUserSecret)> unlockInputs,
        int? newServerKeyEpoch = null)
    {
        ValidateVolume(current);
        int epoch = newServerKeyEpoch ?? checked(current.ServerKeyEpoch + 1);
        if (epoch <= current.ServerKeyEpoch) throw new ArgumentOutOfRangeException(nameof(newServerKeyEpoch));
        V4Constants.ValidateKey(newServerVolumeKey, nameof(newServerVolumeKey));

        var result = CloneVolume(current);
        result.ServerKeyEpoch = epoch;
        result.UserWrappedServerKeys = new(StringComparer.Ordinal);

        foreach (string userId in current.UserWrappedServerKeys.Keys)
        {
            if (!unlockInputs.TryGetValue(userId, out var input))
                throw new InvalidOperationException($"ユーザー '{userId}' の ServerUnlockKey を取得できません。");
            result.UserWrappedServerKeys[userId] = ServerKeyEnvelope.WrapServerVolumeKey(
                newServerVolumeKey, input.ServerUnlockKey, input.ServerUserSecret,
                current.InstanceId, userId, current.VolumeId, epoch);
        }
        return result;
    }

    public static V4RevocationPlan BuildRevocationPlan(
        V4VolumeCryptoRecord current,
        string revokedUserId,
        IReadOnlyDictionary<string, byte[]> clientUnlockKeys,
        IReadOnlyDictionary<string, (byte[] ServerUnlockKey, byte[] ServerUserSecret)> serverUnlockInputs)
    {
        ValidateVolume(current);
        ArgumentException.ThrowIfNullOrEmpty(revokedUserId);
        if (string.Equals(current.OwnerUserId, revokedUserId, StringComparison.Ordinal))
            throw new InvalidOperationException("ボリューム所有者は共有解除できません。");
        if (current.UserWrappedHybridE2eeKeys.Count > 0)
            throw new InvalidOperationException(
                "複合KEMメンバーを含む共有解除は、各メンバー向けの新E2EE鍵ラップを受け取る経路で実行してください。");

        var members = current.UserWrappedE2eeKeys.Keys
            .Union(current.UserWrappedServerKeys.Keys, StringComparer.Ordinal)
            .Where(id => !string.Equals(id, revokedUserId, StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToArray();
        if (!current.UserWrappedE2eeKeys.ContainsKey(revokedUserId)
            && !current.UserWrappedServerKeys.ContainsKey(revokedUserId))
            throw new InvalidOperationException($"ユーザー '{revokedUserId}' はメンバーではありません。");

        foreach (string member in members)
        {
            if (!clientUnlockKeys.ContainsKey(member))
                throw new InvalidOperationException($"ユーザー '{member}' の ClientUnlockKey が不足しています。");
            if (!serverUnlockInputs.ContainsKey(member))
                throw new InvalidOperationException($"ユーザー '{member}' の ServerUnlockKey が不足しています。");
        }

        byte[] newE2eeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] newServerKey = ServerKeyEnvelope.GenerateServerVolumeKey();
        int newE2eeEpoch = checked(current.E2eeKeyEpoch + 1);
        int newServerEpoch = checked(current.ServerKeyEpoch + 1);
        var result = CloneVolume(current);
        result.E2eeKeyEpoch = newE2eeEpoch;
        result.ServerKeyEpoch = newServerEpoch;
        result.UserWrappedE2eeKeys = new(StringComparer.Ordinal);
        result.UserWrappedServerKeys = new(StringComparer.Ordinal);

        try
        {
            foreach (string member in members)
            {
                result.UserWrappedE2eeKeys[member] = ClientKeyEnvelope.WrapE2eeVolumeKey(
                    clientUnlockKeys[member], newE2eeKey, current.InstanceId, member,
                    current.VolumeId, newE2eeEpoch);
                var input = serverUnlockInputs[member];
                result.UserWrappedServerKeys[member] = ServerKeyEnvelope.WrapServerVolumeKey(
                    newServerKey, input.ServerUnlockKey, input.ServerUserSecret,
                    current.InstanceId, member, current.VolumeId, newServerEpoch);
            }
        }
        catch
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(newE2eeKey);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(newServerKey);
            throw;
        }

        // 既存チャンクは旧 E2EE/サーバー鍵で保護されているため、
        // revoke を完全な過去データ失効として扱うには全チャンク再暗号化が必須。
        return new V4RevocationPlan(result, newE2eeKey, newServerKey, ExistingFilesRequireReencryption: true);
    }

    private static void ValidateVolume(V4VolumeCryptoRecord volume)
    {
        ArgumentNullException.ThrowIfNull(volume);
        if (volume.CryptoFormatVersion != V4Constants.CryptoFormatVersion)
            throw new InvalidDataException("旧形式または未知の v4 ボリュームです。");
        if (string.IsNullOrWhiteSpace(volume.InstanceId) || string.IsNullOrWhiteSpace(volume.VolumeId))
            throw new InvalidDataException("v4 ボリューム識別子が不足しています。");
        if (volume.E2eeKeyEpoch < 1 || volume.ServerKeyEpoch < 1)
            throw new InvalidDataException("v4 鍵世代が不正です。");
    }

    private static V4VolumeCryptoRecord CloneVolume(V4VolumeCryptoRecord source)
        => new()
        {
            CryptoFormatVersion = source.CryptoFormatVersion,
            InstanceId = source.InstanceId,
            VolumeId = source.VolumeId,
            OwnerUserId = source.OwnerUserId,
            CipherSuiteId = source.CipherSuiteId,
            E2eeKeyEpoch = source.E2eeKeyEpoch,
            ServerKeyEpoch = source.ServerKeyEpoch,
            ChunkSize = source.ChunkSize,
            SharedMode = source.SharedMode,
            UserWrappedE2eeKeys = new(source.UserWrappedE2eeKeys, StringComparer.Ordinal),
            UserWrappedHybridE2eeKeys = new(source.UserWrappedHybridE2eeKeys, StringComparer.Ordinal),
            UserWrappedServerKeys = new(source.UserWrappedServerKeys, StringComparer.Ordinal),
        };
}

public sealed record V4RevocationPlan(
    V4VolumeCryptoRecord Volume,
    byte[] NewE2eeVolumeKey,
    byte[] NewServerVolumeKey,
    bool ExistingFilesRequireReencryption);
