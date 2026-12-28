using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Owns one short-lived signing operation. Prefer a disposable platform key
/// handle without exporting expanded secrets. A managed fallback preserves interoperability.</summary>
/// <remarks>Disposal releases the platform key handle; it does not guarantee erasure of
/// every provider scratch buffer or OS copy. Bouncy Castle has no explicit erasure API
/// for its expanded private key. Dropping its reference is not zeroization.</remarks>
internal sealed class V8CommunicationSigningKey : IDisposable
{
    private MLDsa? _native;
    private MLDsaPrivateKeyParameters? _managed;
    private bool _disposed;

    private V8CommunicationSigningKey(MLDsa native) => _native = native;
    private V8CommunicationSigningKey(MLDsaPrivateKeyParameters managed) => _managed = managed;

    internal static bool NativeSupported => !OperatingSystem.IsBrowser()
        && !OperatingSystem.IsAndroid() && MLDsa.IsSupported;

    internal static V8CommunicationSigningKey FromSeed(byte[] seed)
    {
        ArgumentNullException.ThrowIfNull(seed);
        if (seed.Length != 32) throw new ArgumentException("Invalid ML-DSA seed size.", nameof(seed));
        // Never silently fall back after a supported provider fails.
        return NativeSupported
            ? new(MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed))
            : new(MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed));
    }

    internal byte[] GetPublicKeyEncoded()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _native is { } native ? native.ExportMLDsaPublicKey() : _managed!.GetPublicKeyEncoded();
    }

    internal byte[] Sign(byte[] message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        // Pure ML-DSA, empty context, identical to the original wire format.
        return _native is { } native ? native.SignData(message) : V8SlotSignatures.Sign(message, _managed!);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _managed = null;
        var native = _native;
        _native = null;
        native?.Dispose();
    }
}
