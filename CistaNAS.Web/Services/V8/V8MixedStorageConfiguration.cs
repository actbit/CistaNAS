using CistaNAS.Web.Configuration;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Resolves explicit mixed locations without changing the existing
/// legacy Storage configuration or implicitly enabling any writer.</summary>
internal static class V8MixedStorageConfiguration
{
    internal static bool HasConfiguration(V8MixedLegacyServingOptions mixed)
        => mixed.Enabled || mixed.V8BucketOrContainer is not null || mixed.V8PathPrefix is not null
            || mixed.VerificationMaxBytes is not null || mixed.LegacySettingsSha256 is not null || mixed.VerificationTimeoutSeconds != 60;

    internal static (string Bucket, string Prefix) ResolveV8(CistaNasOptions options)
    {
        var mode = options.V8.NormalPostgreSqlWriteServing;
        var mixed = mode.MixedLegacy;
        if (!mixed.Enabled)
        {
            if (HasConfiguration(mixed)) throw new InvalidDataException("Inactive mixed storage settings are not accepted.");
            return (options.Storage.BucketOrContainer ?? "", options.Storage.PathPrefix ?? "");
        }
        if (!mode.RequireSignedVolumeCreationProofs || !string.Equals(options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(options.Storage.Provider, "s3", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(options.Storage.BucketOrContainer) || string.IsNullOrWhiteSpace(mixed.V8BucketOrContainer)
            || string.Equals(options.Storage.BucketOrContainer, mixed.V8BucketOrContainer, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(mixed.V8PathPrefix) || !SafePrefix(mixed.V8PathPrefix)
            || options.Storage.PathPrefix is { Length: > 0 } legacyPrefix && !SafePrefix(legacyPrefix.TrimEnd('/')))
            throw new InvalidDataException("Mixed V7/V8 requires strict PostgreSQL with explicit distinct S3 buckets and V8 prefix.");
        _ = Budget(mixed);
        return (mixed.V8BucketOrContainer, mixed.V8PathPrefix);
    }

    internal static V8PairVerificationBudget Budget(V8MixedLegacyServingOptions mixed)
        => new(mixed.VerificationMaxBytes ?? throw new InvalidDataException("Explicit legacy verification byte budget required."),
            TimeSpan.FromSeconds(mixed.VerificationTimeoutSeconds));

    internal static S3StorageProvider OpenLegacy(CistaNasOptions options)
    {
        _ = ResolveV8(options);
        if (!options.V8.NormalPostgreSqlWriteServing.MixedLegacy.Enabled)
            throw new InvalidDataException("No explicit mixed legacy storage configured.");
        var s = options.Storage;
        // The same exact provider identity is used for legacy operations and
        // its independently qualified marker; ordinary writes remain ordinary.
        return new S3StorageProvider(s.BucketOrContainer!, s.RegionOrConnectionString ?? "us-east-1",
            s.EndpointOverride, s.PathPrefix, s.S3ConditionalRequests, enableImmutableCreate: true);
    }

    private static bool SafePrefix(string prefix)
        => prefix == prefix.Trim() && prefix.Length != 0 && !prefix.Contains('\\')
            && !prefix.Split('/').Any(s => s.Length == 0 || s is "." or ".." || s.Any(char.IsControl));
}
