using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V6;

public sealed record V6TransportKeyExchangeEnvelope(
    byte[] Sntrup761Ciphertext,
    byte[] FrodoKem1344ShakeCiphertext,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag);

/// <summary>
/// v6 の通信鍵交換。サーバーはクライアント公開鍵でカプセル化し、
/// sntrup761 と FrodoKEM-1344-SHAKE の combiner から得た鍵で通信鍵を包む。
/// 生のグループ通信鍵はこのAPIの応答に載せない。
/// </summary>
public static class V6TransportKeyExchange
{
    public static V6TransportKeyExchangeEnvelope Encapsulate(
        V6HybridKemPublicKey clientPublicKey, string groupName, int keyEpoch,
        ReadOnlySpan<byte> transportKey)
    {
        V6Constants.ValidateKey(transportKey, nameof(transportKey));
        V6HybridKemEncapsulation encapsulated = V6HybridKemProvider.Encapsulate(
            clientPublicKey, groupName, "group-transport", keyEpoch);
        byte[] wrapKey = DeriveWrapKey(encapsulated.SharedSecret, groupName, keyEpoch,
            clientPublicKey, encapsulated.Ciphertext);
        byte[] nonce = RandomNumberGenerator.GetBytes(V6Constants.NonceSize);
        byte[] ciphertext = new byte[transportKey.Length];
        byte[] tag = new byte[V6Constants.TagSize];
        byte[] aad = BuildAad(groupName, keyEpoch, clientPublicKey, encapsulated.Ciphertext);
        try
        {
            using var aes = new AesGcm(wrapKey, V6Constants.TagSize);
            aes.Encrypt(nonce, transportKey, ciphertext, tag, aad);
            return new V6TransportKeyExchangeEnvelope(
                encapsulated.Ciphertext.Sntrup761,
                encapsulated.Ciphertext.FrodoKem1344Shake,
                nonce, ciphertext, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encapsulated.SharedSecret);
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] Decapsulate(
        V6HybridKemPrivateKey clientPrivateKey, V6HybridKemPublicKey clientPublicKey,
        V6TransportKeyExchangeEnvelope envelope, string groupName, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        V6Constants.ValidateNonce(envelope.Nonce);
        V6Constants.ValidateTag(envelope.Tag);
        if (envelope.Ciphertext.Length != V6Constants.KeySize)
            throw new CryptographicException("v6 通信鍵交換の暗号文長が不正です。");
        var ciphertext = new V6HybridKemCiphertext(
            envelope.Sntrup761Ciphertext, envelope.FrodoKem1344ShakeCiphertext);
        byte[] shared = V6HybridKemProvider.Decapsulate(
            clientPrivateKey, clientPublicKey, ciphertext, groupName, "group-transport", keyEpoch);
        byte[] wrapKey = DeriveWrapKey(shared, groupName, keyEpoch, clientPublicKey, ciphertext);
        byte[] aad = BuildAad(groupName, keyEpoch, clientPublicKey, ciphertext);
        byte[] key = new byte[V6Constants.KeySize];
        try
        {
            using var aes = new AesGcm(wrapKey, V6Constants.TagSize);
            aes.Decrypt(envelope.Nonce, envelope.Ciphertext, envelope.Tag, key, aad);
            V6Constants.ValidateKey(key, "transport key");
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private static byte[] DeriveWrapKey(ReadOnlySpan<byte> shared, string groupName, int keyEpoch,
        V6HybridKemPublicKey publicKey, V6HybridKemCiphertext ciphertext)
    {
        byte[] context = BuildAad(groupName, keyEpoch, publicKey, ciphertext);
        byte[] prk = V6Kdf.HkdfExtractSha512(SHA512.HashData(context), shared);
        try
        {
            return V6Kdf.HkdfExpandSha512(prk,
                V6BinaryEncoding.EncodeDomain("CistaNAS/v6/transport-key-wrap",
                    V6ContextField.String("suite", V6Constants.KeyExchangeSuiteId),
                    V6ContextField.Bytes("contextHash", SHA512.HashData(context))), V6Constants.KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context);
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    private static byte[] BuildAad(string groupName, int keyEpoch,
        V6HybridKemPublicKey publicKey, V6HybridKemCiphertext ciphertext)
        => V6BinaryEncoding.EncodeDomain("CistaNAS/v6/transport-key-exchange",
            V6ContextField.String("groupName", groupName),
            V6ContextField.Int32("keyEpoch", keyEpoch),
            V6ContextField.Bytes("publicSntrup761", publicKey.Sntrup761),
            V6ContextField.Bytes("publicFrodoKem1344Shake", publicKey.FrodoKem1344Shake),
            V6ContextField.Bytes("ciphertextSntrup761", ciphertext.Sntrup761),
            V6ContextField.Bytes("ciphertextFrodoKem1344Shake", ciphertext.FrodoKem1344Shake));
}
