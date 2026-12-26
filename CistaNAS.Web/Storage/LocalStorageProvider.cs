using System.Runtime.InteropServices;

namespace CistaNAS.Web.Storage;

/// <summary>ローカルファイルシステムを使用する IStorageProvider 実装（デフォルト）。</summary>
public sealed class LocalStorageProvider : IStorageProvider
{
    // Windows の置換中に同じパスが一時的に開けなくなることを防ぐ。
    // 同一プロセスの複数 provider 間でも共有し、ロック数は固定にする。
    private static readonly SemaphoreSlim[] BlobGates = Enumerable.Range(0, 256)
        .Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    private readonly string _basePath;
    private readonly bool _enableImmutableCreate;
    public bool SupportsImmutableCreate => _enableImmutableCreate
        && (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsWindows());

    public string RecoveryIdentity => System.Text.Json.JsonSerializer.Serialize(new[]
    {
        "local", OperatingSystem.IsWindows() ? _basePath.ToUpperInvariant() : _basePath,
    });

    private static SemaphoreSlim GetBlobGate(string fullPath)
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        return BlobGates[(uint)comparer.GetHashCode(Path.GetFullPath(fullPath)) % (uint)BlobGates.Length];
    }

    public LocalStorageProvider(string basePath) : this(basePath, false) { }

    public LocalStorageProvider(string basePath, bool enableImmutableCreate)
    {
        _enableImmutableCreate = enableImmutableCreate;
        _basePath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(basePath));
        Directory.CreateDirectory(_basePath);
    }

    public async Task<byte[]?> ReadAsync(string blobPath, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(blobPath);
        var gate = GetBlobGate(fullPath);
        await gate.WaitAsync(ct);
        try
        {
            // 開いた版を最後まで読み、置換中の一時的な未存在を外へ返さない。
            await using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var output = new MemoryStream();
            await fs.CopyToAsync(output, ct);
            return output.ToArray();
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        finally { gate.Release(); }
    }

    public async Task<bool> CopyToAsync(string blobPath, Stream destination, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(blobPath);
        var gate = GetBlobGate(fullPath);
        await gate.WaitAsync(ct);
        try
        {
            FileStream source;
            try
            {
                source = new FileStream(fullPath, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }

            await using (source)
                await source.CopyToAsync(destination, ct);
            return true;
        }
        finally { gate.Release(); }
    }

    public async Task<bool> TryCreateImmutableAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        if (!SupportsImmutableCreate) throw new NotSupportedException("Immutable local object creation is not enabled.");
        ArgumentNullException.ThrowIfNull(content);
        ct.ThrowIfCancellationRequested();

        string path = ToFullPath(blobPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        bool ownsTemp = false;
        try
        {
            await using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                81920, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                ownsTemp = true;
                await content.CopyToAsync(stream, ct);
                await stream.FlushAsync(ct);
                stream.Flush(flushToDisk: true);
            }

            ct.ThrowIfCancellationRequested();
            // A same-filesystem hard link publishes the complete file under a new name, or
            // fails without modifying the destination. File.Move can fall back to a copy.
            // This does not fsync the containing directory or promise power-loss durability.
            return LocalImmutablePublication.Link(temp, path);
        }
        finally
        {
            if (ownsTemp)
            {
                try { File.Delete(temp); }
                catch (IOException) { /* Do not mask publication status with temp cleanup failure. */ }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    public async Task WriteAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(blobPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        using var fs = File.Create(fullPath);
        await content.CopyToAsync(fs, ct);
    }

    // A stable lock file is never unlinked; FileShare.None is held only
    // during the bounded read/replace. Admission itself persists after the
    // handle closes, and is never deleted or released by a timeout.
    internal Task<bool> CompareExchangeCanonicalAdmissionAsync(byte[]? expected,
        byte[] replacement, CancellationToken ct)
        => CompareExchangeLocalAdmissionAsync(CanonicalStorageAdmission.Key, CanonicalStorageAdmission.MaxBytes,
            expected, replacement, ct);

    // This distinct key is reserved for the local V8 authority, never for legacy admission.
    internal const string V8WriterAdmissionKey = ".v8-local-writer-admission.json";
    internal const int V8WriterAdmissionMaxBytes = 4096;
    internal Task<bool> CompareExchangeV8WriterAdmissionAsync(byte[]? expected, byte[] replacement, CancellationToken ct)
        => CompareExchangeLocalAdmissionAsync(V8WriterAdmissionKey, V8WriterAdmissionMaxBytes,
            expected, replacement, ct);

    internal Task<byte[]?> ReadV8WriterAdmissionAsync(CancellationToken ct)
        => ReadBoundedLocalAdmissionAsync(ToFullPath(V8WriterAdmissionKey), V8WriterAdmissionMaxBytes, ct);

    private async Task<bool> CompareExchangeLocalAdmissionAsync(string reservedKey, int maxBytes,
        byte[]? expected, byte[] replacement, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (replacement.Length < 1 || replacement.Length > maxBytes || expected is not null &&
            (expected.Length < 1 || expected.Length > maxBytes)) throw new ArgumentException("Invalid admission length.");
        string statePath = ToFullPath(reservedKey);
        string lockPath = statePath + ".lock";
        if (new FileInfo(statePath).LinkTarget is not null || new FileInfo(lockPath).LinkTarget is not null)
            throw new InvalidDataException("Linked canonical admission objects are not accepted.");
        FileStream gate;
        try
        {
            gate = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return false; // busy or unavailable, never infer admission
        }
        await using (gate)
        {
            byte[]? current = await ReadBoundedLocalAdmissionAsync(statePath, maxBytes, ct);
            if (expected is null ? current is not null
                : current is null || !current.AsSpan().SequenceEqual(expected))
                return false;
            using var output = new MemoryStream(replacement, writable: false);
            await WriteAtomicAsync(reservedKey, output, ct);
            return true;
        }
    }

    private static async Task<byte[]?> ReadBoundedLocalAdmissionAsync(string statePath, int maxBytes, CancellationToken ct)
    {
        if (new FileInfo(statePath).LinkTarget is not null)
            throw new InvalidDataException("Linked local admission objects are not accepted.");
        FileStream opened;
        try { opened = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read); }
        catch (FileNotFoundException) { return null; } // only exact not-found is absence
        await using var input = opened;
        if (input.Length < 1 || input.Length > maxBytes)
            throw new InvalidDataException("Local storage admission has an invalid length.");
        byte[] current = new byte[(int)input.Length];
        await input.ReadExactlyAsync(current, ct);
        if (input.ReadByte() != -1) throw new InvalidDataException("Local admission changed during read.");
        return current;
    }

    public async Task WriteAtomicAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(blobPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        // GUID を付与して同時実行時の衝突を防止（他プロバイダーとの整合性）
        string tmpPath = fullPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var fs = File.Create(tmpPath))
            {
                await content.CopyToAsync(fs, ct);
                await fs.FlushAsync(ct);
                fs.Flush(flushToDisk: true);
            }
            ct.ThrowIfCancellationRequested();
            var gate = GetBlobGate(fullPath);
            await gate.WaitAsync(ct);
            try
            {
                // Windows の一時的なファイルハンドル競合で置換に失敗することがある。
                // 旧版を消さず、同じ一時ファイルのアトミックな置換だけを再試行する。
                const int maxRetries = 5;
                for (int attempt = 0; ; attempt++)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        File.Move(tmpPath, fullPath, overwrite: true);
                        break;
                    }
                    catch (Exception ex) when (attempt < maxRetries && IsRetryableWindowsMoveFailure(ex))
                    {
                        await Task.Delay(25 << attempt, ct);
                    }
                }
            }
            finally { gate.Release(); }
        }
        finally
        {
            // 失敗した書き込みの平文メタデータを残さない。
            if (File.Exists(tmpPath)) File.Delete(tmpPath);
        }
    }

    private static bool IsRetryableWindowsMoveFailure(Exception error)
    {
        // Exact Win32 HRESULTs: ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION.
        // Windows can return ACCESS_DENIED for a replacement even on writable paths.
        return OperatingSystem.IsWindows() && error is (IOException or UnauthorizedAccessException)
            && (error.HResult == unchecked((int)0x80070005)
                || error.HResult == unchecked((int)0x80070020)
                || error.HResult == unchecked((int)0x80070021));
    }

    public Task DeleteAsync(string blobPath, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(blobPath);
        if (File.Exists(fullPath)) File.Delete(fullPath);
        return Task.CompletedTask;
    }

    public Task<bool> ExistsAsync(string blobPath, CancellationToken ct = default)
    {
        return Task.FromResult(File.Exists(ToFullPath(blobPath)));
    }

    public Task<IReadOnlyList<string>> ListAsync(string? prefix, CancellationToken ct = default)
    {
        var results = new List<string>();
        if (!Directory.Exists(_basePath)) return Task.FromResult<IReadOnlyList<string>>(results);

        if (string.IsNullOrEmpty(prefix))
        {
            foreach (var file in Directory.GetFiles(_basePath))
                results.Add(Path.GetFileName(file));
            foreach (var dir in Directory.GetDirectories(_basePath))
                ListRecursive(dir, _basePath, results);
        }
        else
        {
            // 一覧取得も Read/Write/Delete と同じパス検証を通す。
            // ここを直接 Path.Combine すると、絶対パスや .. を含む prefix で
            // ベースディレクトリ外を列挙できる。
            string prefixDir = ToFullPath(prefix);
            if (Directory.Exists(prefixDir))
                ListRecursive(prefixDir, _basePath, results);
        }

        return Task.FromResult<IReadOnlyList<string>>(results);
    }

    public async Task<IDisposable> AcquireLockAsync(string lockPath, CancellationToken ct = default)
    {
        string fullPath = ToFullPath(lockPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            FileStream? lockStream = null;
            try
            {
                lockStream = new FileStream(fullPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    lockStream.Lock(0, 1);
                return new FileLockReleaser(lockStream);
            }
            catch (IOException)
            {
                lockStream?.Dispose();
                await Task.Delay(50, ct);
            }
            catch
            {
                lockStream?.Dispose();
                throw;
            }
        }
    }

    /// <summary>ローカルファイルベースのロックは削除不要（インターフェース実装のみ）。</summary>
    public void RemoveLock(string lockPath)
    {
        // ファイルベースロックは IDisposable で自動解放されるため、ここでは何もしない
    }

    /// <summary>
    /// blobPath を <see cref="_basePath"/> 配下に解決する。
    /// パストラバーサルを防ぐため、絶対パス・".." セグメント・ベース外パスを拒否する。
    /// </summary>
    private string ToFullPath(string blobPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(blobPath);

        // 1. 絶対パスを拒否（Path.Combine の第二引数絶対パス上書き攻撃を防ぐ）
        if (Path.IsPathRooted(blobPath))
            throw new UnauthorizedAccessException("絶対パスは使用できません。");

        // 2. セグメント単位のチェック: ".." および "." を拒否。
        // 部分文字列一致（例: "version..1.0"）ではなく、パス区切りで分割して検査することで
        // 正当なボリューム名（.. を含む）でも動作するようにする。
        string normalizedSeparators = blobPath.Replace('/', Path.DirectorySeparatorChar)
                                             .Replace('\\', Path.DirectorySeparatorChar);
        foreach (var segment in normalizedSeparators.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == "..")
                throw new UnauthorizedAccessException("相対親参照 (..) は使用できません。");
            if (segment == ".")
                throw new UnauthorizedAccessException("相対カレント参照 (.) は使用できません。");
        }

        // 3. 正規化してベース配下であることを確認
        var normalized = Path.GetFullPath(
            Path.Combine(_basePath, blobPath.Replace('/', Path.DirectorySeparatorChar)));
        var baseFull = Path.GetFullPath(_basePath)
            .TrimEnd(Path.DirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        var normalizedNoSep = normalized.TrimEnd(Path.DirectorySeparatorChar);
        var baseFullNoSep = Path.GetFullPath(_basePath).TrimEnd(Path.DirectorySeparatorChar);

        if (!normalized.StartsWith(baseFull, StringComparison.Ordinal)
            && !string.Equals(normalizedNoSep, baseFullNoSep, StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException("パスがベースディレクトリ外です。");
        }
        return normalized;
    }

    private static void ListRecursive(string dir, string basePath, List<string> results)
    {
        foreach (var file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            results.Add(Path.GetRelativePath(basePath, file).Replace('\\', '/'));
    }

    private sealed class FileLockReleaser(FileStream fs) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                try { fs.Unlock(0, 1); } catch (IOException) { }
            fs.Dispose();
        }
    }
}
