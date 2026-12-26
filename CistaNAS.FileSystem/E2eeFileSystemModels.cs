using CistaNAS.Client.Api;

namespace CistaNAS.FileSystem;

/// <summary>ファイルシステム層のオープン動作。</summary>
public enum E2eeOpenDisposition
{
    Open,
    OpenOrCreate,
    CreateNew,
    CreateAlways,
    Truncate,
}

/// <summary>共通E2EE層へ渡すファイルオープン権限。</summary>
public enum E2eeFileAccess
{
    Read,
    ReadWrite,
}

/// <summary>FUSE/Dokan/SMBアダプターから共通層へ渡す設定。</summary>
public sealed record E2eeFileSystemOptions
{
    public int ChunkCacheBytes { get; init; } = 64 * 1024 * 1024;
    public TimeSpan CatalogCacheDuration { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>The V7 volume identity from the current unlock. Never reuse across remounts.</summary>
    public string? UnlockedV7VolumeId { get; init; }
    public bool CaseSensitive { get; init; }
    public bool RejectWindowsReservedNames { get; init; } = true;
}

/// <summary>共通E2EE層が公開する平文ファイルシステムエントリ。</summary>
public sealed record E2eeFileSystemEntry(
    string Name,
    string Path,
    string Id,
    bool IsDirectory,
    long Length,
    DateTimeOffset CreatedAt,
    DateTimeOffset ModifiedAt,
    long? CatalogRevision = null);

/// <summary>アダプターへ返す範囲ロックの解放ハンドル。</summary>
public interface IE2eeFileLock : IAsyncDisposable
{
    long Offset { get; }
    long Length { get; }
    bool Exclusive { get; }
}

/// <summary>暗号化検証に失敗したデータを平文として返さないための例外。</summary>
public sealed class E2eeIntegrityException(string message, Exception? inner = null)
    : IOException(message, inner);

/// <summary>他クライアントの更新を検出した場合の競合エラー。</summary>
public sealed class E2eeConflictException(string message, Exception? inner = null)
    : IOException(message, inner);

internal sealed class E2eeFileExistsException() : IOException("The file already exists.");
internal sealed class E2eeDirectoryNotEmptyException() : IOException("The directory is not empty.");

internal sealed class E2eePathIsDirectoryException() : IOException("フォルダはファイルとして開けません。");

internal sealed record FileSystemCatalog(
    IReadOnlyDictionary<string, E2eeFileSystemEntry> Entries,
    IReadOnlyDictionary<string, E2eeFileEntry> FilesById,
    long Revision,
    DateTimeOffset LoadedAt);
