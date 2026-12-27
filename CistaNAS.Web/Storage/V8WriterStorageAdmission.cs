namespace CistaNAS.Web.Storage;

/// <summary>Provider-neutral V8 writer marker primitive. No runtime activation,
/// database claim, TTL, generic write fallback, marker removal or recovery.
/// The marker is separate from the canonical server admission.</summary>
internal static class V8WriterStorageAdmission
{
    internal const string Key = LocalStorageProvider.V8WriterAdmissionKey;
    internal const int MaxBytes = LocalStorageProvider.V8WriterAdmissionMaxBytes;

    internal static bool IsSupported(IStorageProvider storage) =>
        storage is LocalStorageProvider { SupportsImmutableCreate: true }
        || storage is S3StorageProvider { SupportsV8WriterAdmission: true };

    internal static async Task QualifyAsync(IStorageProvider storage, CancellationToken ct)
    {
        if (IsSupported(storage)) return;
        if (storage is S3StorageProvider s3) await s3.QualifyV8WriterAdmissionAsync(ct);
        if (!IsSupported(storage))
            throw new NotSupportedException("V8 writer storage admission requires qualified immutable and conditional operations.");
    }

    internal static Task<byte[]?> ReadAsync(IStorageProvider storage, CancellationToken ct)
        => storage switch
        {
            LocalStorageProvider local => local.ReadV8WriterAdmissionAsync(ct),
            S3StorageProvider s3 => s3.ReadV8WriterAdmissionAsync(ct),
            _ => throw new NotSupportedException("No bounded V8 writer marker read exists for this provider.")
        };

    internal static Task<bool> CompareExchangeAsync(IStorageProvider storage, byte[]? expected,
        byte[] replacement, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        if (replacement.Length is < 1 or > MaxBytes || expected is not null && (expected.Length is < 1 or > MaxBytes))
            throw new ArgumentException("V8 writer marker is outside the bounded shape.");
        ct.ThrowIfCancellationRequested();
        if (!IsSupported(storage)) throw new NotSupportedException("The V8 writer marker provider is not qualified.");
        return storage switch
        {
            LocalStorageProvider local => local.CompareExchangeV8WriterAdmissionAsync(expected?.ToArray(), replacement.ToArray(), ct),
            S3StorageProvider s3 => s3.CompareExchangeV8WriterAdmissionAsync(expected?.ToArray(), replacement.ToArray(), ct),
            _ => throw new NotSupportedException("No qualified V8 writer compare/exchange exists for this provider.")
        };
    }
}
