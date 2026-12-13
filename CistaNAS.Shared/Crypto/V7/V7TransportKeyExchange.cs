using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V7;

public sealed record V7TransportKeyExchangeEnvelope(
    byte[] Sntrup761Ciphertext,
    byte[] FrodoKem1344ShakeCiphertext,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag);

/// <summary>
/// v7 の通信鍵交換。サーバーはクライアント公開鍵でカプセル化し、
/// sntrup761 と FrodoKEM-1344-SHAKE の combiner から得た鍵で通信鍵を包む。
/// 生のグループ通信鍵はこのAPIの応答に載せない。
/// </summary>
public static class V7TransportKeyExchange
{
    public static V7TransportKeyExchangeEnvelope Encapsulate(
        V7HybridKemPublicKey clientPublicKey, string groupName, int keyEpoch,
        ReadOnlySpan<byte> transportKey)
    {
        V7Constants.ValidateKey(transportKey, nameof(transportKey));
        V7HybridKemEncapsulation encapsulated = V7HybridKemProvider.Encapsulate(
            clientPublicKey, groupName, "group-transport", keyEpoch);
        byte[] wrapKey = DeriveWrapKey(encapsulated.SharedSecret, groupName, keyEpoch,
            clientPublicKey, encapsulated.Ciphertext);
        byte[] nonce = RandomNumberGenerator.GetBytes(V7Constants.NonceSize);
        byte[] ciphertext = new byte[transportKey.Length];
        byte[] tag = new byte[V7Constants.TagSize];
        byte[] aad = BuildAad(groupName, keyEpoch, clientPublicKey, encapsulated.Ciphertext);
        try
        {
            Span<byte> packet = stackalloc byte[V7Constants.KeySize + V7Constants.TagSize];
            V7Aead.Process(true, wrapKey, nonce, transportKey, aad, packet);
            packet[..V7Constants.KeySize].CopyTo(ciphertext);
            packet[V7Constants.KeySize..].CopyTo(tag);
            return new V7TransportKeyExchangeEnvelope(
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
        V7HybridKemPrivateKey clientPrivateKey, V7HybridKemPublicKey clientPublicKey,
        V7TransportKeyExchangeEnvelope envelope, string groupName, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        V7Constants.ValidateNonce(envelope.Nonce);
        V7Constants.ValidateTag(envelope.Tag);
        if (envelope.Ciphertext.Length != V7Constants.KeySize)
            throw new CryptographicException("v7 通信鍵交換の暗号文長が不正です。");
        var ciphertext = new V7HybridKemCiphertext(
            envelope.Sntrup761Ciphertext, envelope.FrodoKem1344ShakeCiphertext);
        byte[] shared = V7HybridKemProvider.Decapsulate(
            clientPrivateKey, clientPublicKey, ciphertext, groupName, "group-transport", keyEpoch);
        byte[] wrapKey = DeriveWrapKey(shared, groupName, keyEpoch, clientPublicKey, ciphertext);
        byte[] aad = BuildAad(groupName, keyEpoch, clientPublicKey, ciphertext);
        byte[] key = new byte[V7Constants.KeySize];
        try
        {
            V7Aead.Process(false, wrapKey, envelope.Nonce,
                [.. envelope.Ciphertext, .. envelope.Tag], aad, key);
            V7Constants.ValidateKey(key, "transport key");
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
        V7HybridKemPublicKey publicKey, V7HybridKemCiphertext ciphertext)
    {
        byte[] context = BuildAad(groupName, keyEpoch, publicKey, ciphertext);
        byte[] prk = V7Kdf.HkdfExtractSha512(SHA512.HashData(context), shared);
        try
        {
            return V7Kdf.HkdfExpandSha512(prk,
                V7BinaryEncoding.EncodeDomain("CistaNAS/v7/transport-key-wrap",
                    V7ContextField.String("suite", V7Constants.KeyExchangeSuiteId),
                    V7ContextField.Bytes("contextHash", SHA512.HashData(context))), V7Constants.KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context);
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    private static byte[] BuildAad(string groupName, int keyEpoch,
        V7HybridKemPublicKey publicKey, V7HybridKemCiphertext ciphertext)
        => V7BinaryEncoding.EncodeDomain("CistaNAS/v7/transport-key-exchange",
            V7ContextField.String("groupName", groupName),
            V7ContextField.Int32("keyEpoch", keyEpoch),
            V7ContextField.Bytes("publicSntrup761", publicKey.Sntrup761),
            V7ContextField.Bytes("publicFrodoKem1344Shake", publicKey.FrodoKem1344Shake),
            V7ContextField.Bytes("ciphertextSntrup761", ciphertext.Sntrup761),
            V7ContextField.Bytes("ciphertextFrodoKem1344Shake", ciphertext.FrodoKem1344Shake));
}
