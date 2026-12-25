namespace CistaNAS.Web.Storage;

/// <summary>Dedicated, bounded compare/exchange for a non-expiring canonical
/// server admission object. No generic write fallback, deletion or TTL.</summary>
internal static class CanonicalStorageAdmission
{
    internal const string Key = ".canonical-server-admission.json";
    internal const int MaxBytes = 4096;

    internal static bool IsSupported(IStorageProvider storage) => storage is LocalStorageProvider
        || storage is S3StorageProvider { SupportsCanonicalAdmission: true };

    internal static async Task QualifyIfNeededAsync(IStorageProvider storage, bool allowCompatible, CancellationToken ct)
    {
        if (IsSupported(storage)) return;
        if (allowCompatible && storage is S3StorageProvider compatible)
            await compatible.QualifyCompatibleCanonicalAdmissionAsync(ct);
        if (!IsSupported(storage))
            throw new NotSupportedException("Canonical storage admission is not explicitly qualified on this provider.");
    }

    internal static Task<bool> CompareExchangeAsync(IStorageProvider storage, byte[]? expected,
        byte[] replacement, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        if (replacement.Length is < 1 or > MaxBytes
            || (expected is not null && (expected.Length is < 1 or > MaxBytes)))
            throw new ArgumentException("Canonical admission content is outside the bounded shape.");
        // Only known concrete providers may perform this dedicated CAS.
        return storage switch
        {
            LocalStorageProvider local => local.CompareExchangeCanonicalAdmissionAsync(expected?.ToArray(), replacement.ToArray(), ct),
            S3StorageProvider s3 => s3.CompareExchangeCanonicalAdmissionAsync(expected?.ToArray(), replacement.ToArray(), ct),
            _ => throw new NotSupportedException("This provider has no qualified canonical storage admission.")
        };
    }
}
