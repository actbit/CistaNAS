namespace CistaNAS.Web.Storage;

/// <summary>
/// メタデータ保存先の抽象インターフェース。
/// 実装: LocalStorageProvider, S3StorageProvider, AzureBlobStorageProvider, GcsStorageProvider
/// </summary>
public interface IStorageProvider
{
    /// <summary>保存先を特定する安定した識別子。資格情報を含めず、鍵更新でも変わらない。</summary>
    string RecoveryIdentity => throw new NotSupportedException("This provider must identify its SQLite recovery destination.");

    Task<byte[]?> ReadAsync(string blobPath, CancellationToken ct = default);

    /// <summary>Copy an object to the caller-owned stream; return false if its source did not exist.</summary>
    async Task<bool> CopyToAsync(string blobPath, Stream destination, CancellationToken ct = default)
    {
        // Compatibility for custom providers. Built-in providers stream directly.
        byte[]? data = await ReadAsync(blobPath, ct);
        if (data is null) return false;
        await destination.WriteAsync(data, ct);
        return true;
    }

    /// <summary>Explicitly enabled no-replace object publication, independent of existing overwrite paths.</summary>
    bool SupportsImmutableCreate => false;

    /// <summary>Publish an object once. False means the key already exists, never that its content matches.
    /// Caller owns the stream. Errors/cancellation can leave the result unknown; never retry via overwrite.</summary>
    Task<bool> TryCreateImmutableAsync(string blobPath, Stream content, CancellationToken ct = default)
        => throw new NotSupportedException("Immutable object creation is not enabled on this storage provider.");

    Task WriteAsync(string blobPath, Stream content, CancellationToken ct = default);
    Task WriteAtomicAsync(string blobPath, Stream content, CancellationToken ct = default);
    Task DeleteAsync(string blobPath, CancellationToken ct = default);
    Task<bool> ExistsAsync(string blobPath, CancellationToken ct = default);
    Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default);
    Task<IDisposable> AcquireLockAsync(string lockPath, CancellationToken ct = default);
    void RemoveLock(string lockPath);
}
