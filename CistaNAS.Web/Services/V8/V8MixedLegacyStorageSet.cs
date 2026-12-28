using System.Text.Json;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Explicit two-bucket boundary used only by the stopped mixed
/// admission primitive. Both buckets are independently qualified; a live
/// legacy store and its retained copy are never inferred from V8 paths.</summary>
internal sealed record V8MixedLegacyStorageSet(IStorageProvider Live, IStorageProvider? Retained,
    V8PairVerificationBudget Budget)
{
    internal void ValidateLive(IStorageProvider v8)
    {
        ArgumentNullException.ThrowIfNull(Live);
        ArgumentNullException.ThrowIfNull(Budget);
        if (v8 is not S3StorageProvider || Live is not S3StorageProvider
            || ReferenceEquals(v8, Live)) throw new InvalidDataException("Mixed serving requires separate qualified S3 buckets.");
        string[] v8Identity = Parse(v8), oldIdentity = Parse(Live);
        // Even sibling prefixes in a shared bucket are not sufficient for
        // legacy tools with broad listing/delete permissions. Use distinct
        // canonical bucket names at the same actual configured S3 endpoint.
        if (v8Identity[1] != oldIdentity[1] || v8Identity[2] == oldIdentity[2])
            throw new InvalidDataException("The V8 and legacy buckets must be distinct at the same explicit S3 endpoint.");
    }

    internal IStorageProvider RequireRetained(IStorageProvider v8, IStorageProvider retainedV8)
    {
        ValidateLive(v8);
        if (Retained is not LocalStorageProvider || retainedV8 is not LocalStorageProvider)
            throw new InvalidDataException("Independent bounded local retained copies of both stores are required.");
        string[] legacy = JsonSerializer.Deserialize<string[]>(Retained.RecoveryIdentity) ?? [];
        string[] current = JsonSerializer.Deserialize<string[]>(retainedV8.RecoveryIdentity) ?? [];
        if (legacy is not ["local", var legacyPath] || current is not ["local", var v8Path])
            throw new InvalidDataException("Invalid retained object locations.");
        legacyPath = V8NormalReadAdmission.RequireDirectory(legacyPath);
        v8Path = V8NormalReadAdmission.RequireDirectory(v8Path);
        if (V8NormalReadAdmission.Within(legacyPath, v8Path) || V8NormalReadAdmission.Within(v8Path, legacyPath))
            throw new InvalidDataException("Retained legacy and V8 objects may not share or contain each other's directory.");
        return Retained;
    }

    private static string[] Parse(IStorageProvider provider)
    {
        string[] values = JsonSerializer.Deserialize<string[]>(provider.RecoveryIdentity) ?? [];
        if (values is not ["s3", var endpoint, var bucket, _] || string.IsNullOrWhiteSpace(endpoint)
            || bucket.Length is < 3 or > 63 || !AlphaNumeric(bucket[0]) || !AlphaNumeric(bucket[^1])
            || bucket.Any(c => !AlphaNumeric(c) && c != '-' && c != '.'))
            throw new InvalidDataException("Invalid canonical mixed S3 storage identity.");
        return values;
    }

    private static bool AlphaNumeric(char c) => c is >= 'a' and <= 'z' or >= '0' and <= '9';
}
