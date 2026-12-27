namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Public framing only for the existing client-encrypted V8 password vault.
/// This cannot authenticate the ciphertext or prove consent: only a local unlock
/// can verify the AEAD, and the stopped pair must also match its exact logical cut.</summary>
public static class V8VaultEnvelopeWire
{
    public const int MaxEnvelopeBytes = 32 * 1024;
    // Four-byte version, 16-byte salt, 12-byte nonce, at least one encrypted
    // entry-count byte, and 16-byte AEAD tag.
    public const int MinEnvelopeBytes = 49;
    public static bool IsSupportedShape(ReadOnlySpan<byte> envelope)
        => envelope.Length is >= MinEnvelopeBytes and <= MaxEnvelopeBytes
            && envelope[..4].SequenceEqual("C8V\u0001"u8);
}
