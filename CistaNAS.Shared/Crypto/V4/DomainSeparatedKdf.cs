using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V4;

/// <summary>
/// v4 のパスワード起点鍵導出。PasswordRoot は Argon2id で一度だけ計算し、
/// HKDF-SHA512 の用途別 info で認証・クライアント解錠・サーバー解錠を分離する。
/// </summary>
public static class DomainSeparatedKdf
{
    public static byte[] DerivePasswordRoot(string password, V4PasswordKdfSpec spec)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentNullException.ThrowIfNull(spec);
        spec.Validate();

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return Argon2idKdf.Derive(passwordBytes, spec.PasswordSalt,
                spec.TimeCost, spec.MemoryCostKiB, spec.Parallelism, spec.OutputLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static V4DerivedPasswordKeys DerivePasswordKeys(
        string password, V4PasswordKdfSpec spec, string instanceId, string userId)
    {
        ArgumentException.ThrowIfNullOrEmpty(instanceId);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentNullException.ThrowIfNull(spec);
        spec.Validate();

        byte[] root = DerivePasswordRoot(password, spec);
        byte[] prk = HkdfExtractSha512(spec.PasswordSalt, root);
        try
        {
            return new V4DerivedPasswordKeys(
                HkdfExpandSha512(prk, BuildInfo("authentication", instanceId, userId, spec.DerivationVersion), V4Constants.KeySize),
                HkdfExpandSha512(prk, BuildInfo("client-unlock", instanceId, userId, spec.DerivationVersion), V4Constants.KeySize),
                HkdfExpandSha512(prk, BuildInfo("server-unlock", instanceId, userId, spec.DerivationVersion), V4Constants.KeySize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(root);
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    public static byte[] DeriveClientVolumeKek(
        ReadOnlySpan<byte> clientUnlockKey, string instanceId, string userId,
        string volumeId, int e2eeKeyEpoch)
    {
        V4Constants.ValidateKey(clientUnlockKey, nameof(clientUnlockKey));
        return HkdfExpandSha512(clientUnlockKey.ToArray(), BuildInfo(
            "client-volume-wrap", instanceId, userId, volumeId, e2eeKeyEpoch), V4Constants.KeySize);
    }

    public static byte[] DeriveClientFileWrapKek(
        ReadOnlySpan<byte> e2eeVolumeKey, string instanceId, string userId,
        string volumeId, string fileId, int e2eeKeyEpoch, int fileKeyGeneration)
    {
        V4Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        return HkdfExpandSha512(e2eeVolumeKey.ToArray(), BuildInfo(
            "client-file-wrap", instanceId, userId, volumeId, fileId,
            e2eeKeyEpoch, fileKeyGeneration), V4Constants.KeySize);
    }

    public static byte[] DeriveIdentityWrapKek(
        ReadOnlySpan<byte> clientUnlockKey, string instanceId, string userId,
        string keyId, int keyGeneration)
    {
        V4Constants.ValidateKey(clientUnlockKey, nameof(clientUnlockKey));
        return HkdfExpandSha512(clientUnlockKey.ToArray(), BuildInfo(
            "identity-key-wrap", instanceId, userId, keyId, keyGeneration), V4Constants.KeySize);
    }

    /// <summary>ServerUnlockKey と ServerUserSecret の両方を必要とする KEK。</summary>
    public static byte[] DeriveServerUnlockKek(
        ReadOnlySpan<byte> serverUnlockKey, ReadOnlySpan<byte> serverUserSecret,
        string instanceId, string userId, string volumeId, int serverKeyEpoch)
    {
        V4Constants.ValidateKey(serverUnlockKey, nameof(serverUnlockKey));
        V4Constants.ValidateKey(serverUserSecret, nameof(serverUserSecret));
        byte[] prk = HkdfExtractSha512(serverUserSecret, serverUnlockKey);
        try
        {
            return HkdfExpandSha512(prk, BuildInfo(
                "server-volume-unlock", instanceId, userId, volumeId, serverKeyEpoch), V4Constants.KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    public static byte[] DeriveServerFileDek(
        ReadOnlySpan<byte> serverVolumeKey, string instanceId, string volumeId,
        string fileId, int serverKeyEpoch, int fileKeyGeneration)
    {
        V4Constants.ValidateKey(serverVolumeKey, nameof(serverVolumeKey));
        return HkdfExpandSha512(serverVolumeKey.ToArray(), BuildInfo(
            "server-file", instanceId, volumeId, fileId,
            serverKeyEpoch, fileKeyGeneration), V4Constants.KeySize);
    }

    /// <summary>RFC 5869 HKDF-Extract(SHA-512)。引数順は salt, IKM。</summary>
    public static byte[] HkdfExtractSha512(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> inputKeyMaterial)
    {
        byte[] effectiveSalt = salt.IsEmpty ? new byte[64] : salt.ToArray();
        try
        {
            return HMACSHA512.HashData(effectiveSalt, inputKeyMaterial);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(effectiveSalt);
        }
    }

    /// <summary>RFC 5869 HKDF-Expand(SHA-512)。</summary>
    public static byte[] HkdfExpandSha512(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int outputLength)
    {
        if (prk.IsEmpty) throw new ArgumentException("PRK が空です。", nameof(prk));
        if (outputLength is < 1 or > 255 * 64)
            throw new ArgumentOutOfRangeException(nameof(outputLength));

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

    private static byte[] BuildInfo(string purpose, params object[] values)
    {
        var fields = new V4ContextField[values.Length];
        for (int i = 0; i < values.Length; i++)
        {
            fields[i] = values[i] switch
            {
                string s => V4ContextField.String($"p{i}", s),
                int n => V4ContextField.Int32($"p{i}", n),
                long n => V4ContextField.Int64($"p{i}", n),
                ulong n => V4ContextField.UInt64($"p{i}", n),
                byte[] b => V4ContextField.Bytes($"p{i}", b),
                _ => throw new ArgumentException($"未対応の導出コンテキスト値です: {values[i]?.GetType().Name}")
            };
        }
        return V4BinaryEncoding.EncodeDomain($"CistaNAS/v4/{purpose}", fields);
    }
}

public sealed class V4DerivedPasswordKeys : IDisposable
{
    public byte[] AuthenticationKey { get; }
    public byte[] ClientUnlockKey { get; }
    public byte[] ServerUnlockKey { get; }

    public V4DerivedPasswordKeys(byte[] authenticationKey, byte[] clientUnlockKey, byte[] serverUnlockKey)
    {
        AuthenticationKey = authenticationKey;
        ClientUnlockKey = clientUnlockKey;
        ServerUnlockKey = serverUnlockKey;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(AuthenticationKey);
        CryptographicOperations.ZeroMemory(ClientUnlockKey);
        CryptographicOperations.ZeroMemory(ServerUnlockKey);
    }
}
