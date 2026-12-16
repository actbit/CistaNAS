using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Shared.Crypto.V7;
using DokanNet;

namespace CistaNAS.Client;

/// <summary>
/// Dokan ベースの仮想ファイルシステム。
/// CistaNAS のボリューム（E2EE/非E2EE両対応）を Windows エクスプローラーにマウントする。
/// </summary>
public sealed class CistaNasFileSystem : IDokanOperations, IDisposable
{
    private readonly CistaNasApiClient _api;
    private readonly SecureBuffer? _masterKey;  // v1 互換 + v2 オーナーの残置 v1 ファイル読み取り用（VirtualLock + ゼロクリア保護）
    private readonly E2eeV2VolumeState? _v2;    // 共有 v2: VolumeId + epoch ごとの GroupKey（Dispose でゼロクリア）
    private readonly string _volumeName;
    private bool UseChaCha20 => _api.UsesChaCha20(_volumeName);
    private readonly int _chunkSize;
    private readonly bool _isE2ee;  // E2EE モードフラグ

    // Level 1: plainName → fileId（E2EEのみ）
    private readonly ConcurrentDictionary<string, string> _fileIdCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _fileIdCacheSync = new();

    // Level 2: fileId → FileCache（E2EEのみ、メタデータ + fileKey）
    private readonly ConcurrentDictionary<string, FileCache> _cache = new(StringComparer.Ordinal);

    // グローバルチャンクプール: 全ファイル合計20チャンク上限（ハッシュ検証付き）
    private readonly Dictionary<(string FileId, int ChunkIndex), (SecureBuffer Data, string EncryptedHash)> _chunkPool = new();
    private readonly LinkedList<(string FileId, int ChunkIndex)> _chunkLru = new();
    private readonly object _chunkPoolLock = new();
    private const int MaxGlobalChunks = 20;

    // Level 3: ファイル一覧キャッシュ（TTL ベース）
    private readonly ListingCache _listingCache = new();
    private readonly OrdinaryInfoCache _ordinaryInfoCache = new();

    // クオータ統計キャッシュ（Write/Delete 後に無効化）
    private (long UserUsedBytes, long UserQuotaBytes)? _cachedStats;
    private readonly object _statsLock = new();

    /// <summary>
    /// E2EE モードでファイルシステムを作成。
    /// 共有 v2 ボリュームでは <paramref name="masterKey"/> は null 可（v2 メンバーは GroupKey のみ）。
    /// </summary>
    public CistaNasFileSystem(CistaNasApiClient api, byte[]? masterKey, string volumeName,
        int chunkSize = 1048576, E2eeV2VolumeState? v2State = null)
    {
        _api = api;
        _masterKey = masterKey is null ? null : new SecureBuffer(masterKey);
        _v2 = v2State;
        _volumeName = volumeName;
        _chunkSize = chunkSize;
        _isE2ee = true;
    }

    /// <summary>非E2EE モードでファイルシステムを作成。</summary>
    public CistaNasFileSystem(CistaNasApiClient api, string volumeName)
    {
        _api = api;
        _masterKey = null;
        _v2 = null;
        _volumeName = volumeName;
        _chunkSize = 0;
        _isE2ee = false;
    }


    // ---- 内部クラス: ファイルキャッシュ（メタデータ + fileKey のみ。チャンクはグローバルプールで管理） ----

    internal sealed class FileCache
    {
        public string PlainName = "";
        public string FileId = "";
        public int ChunkCount;
        public long PlainLength;
        /// <summary>読み取りキャッシュが属する確定ファイル内容の世代。</summary>
        public long ContentGeneration;

        /// <summary>crypto format v2: このファイルの鍵 epoch。0 = v1 形式（masterKey 派生 fileKey）。</summary>
        public int KeyEpoch;
        /// <summary>crypto format v2: per-file DEK の wrap（GroupKey[KeyEpoch] でラップ）。v1 では null。</summary>
        public WrappedAeadKey? WrappedFileKey;

        private SecureBuffer? _fileKey;
        private byte[]? _fileSalt;
        private readonly object _fileKeyLock = new();
        private bool _fileKeyDisposed;

        internal FileCache CreateReadSnapshot()
        {
            // Copy metadata, not key buffers. A directory refresh or another
            // writer may move the shared entry to a newer committed version.
            lock (this)
                return new FileCache
                {
                    FileId = FileId, PlainName = PlainName, PlainLength = PlainLength,
                    ChunkCount = ChunkCount, ContentGeneration = ContentGeneration,
                    KeyEpoch = KeyEpoch, WrappedFileKey = WrappedFileKey
                };
        }

        /// <summary>FileKey と fileSalt をスレッドセーフに設定。上書き可能（他クライアントの上書きで salt が変わった場合に再導出が必要）。</summary>
        public void SetFileKey(byte[] key, byte[] salt)
        {
            lock (_fileKeyLock)
            {
                if (_fileKeyDisposed) return;
                var replacement = new SecureBuffer((byte[])key.Clone());
                _fileKey?.Dispose(); // 古いキーを VirtualUnlock + ゼロクリア
                _fileKey = replacement; // 呼び出し側とは所有権を分離する。
                if (_fileSalt is not null) CryptographicOperations.ZeroMemory(_fileSalt);
                // 呼び出し側の一時バッファをCleanupでゼロクリアしても、
                // キャッシュが保持するsaltまで破壊されないよう所有権を分離する。
                _fileSalt = (byte[])salt.Clone();
            }
        }

        /// <summary>FileKey と fileSalt のコピーを返す。呼び出し側が使用後に消去する。</summary>
        public bool TryGetFileKey(out byte[]? key, out byte[]? salt)
        {
            lock (_fileKeyLock)
            {
                key = _fileKey is null ? null : (byte[])_fileKey.Buffer.Clone();
                salt = _fileSalt is null ? null : (byte[])_fileSalt.Clone();
                return _fileKey is not null;
            }
        }

        /// <summary>FileKey を VirtualUnlock + ゼロクリア、fileSalt をゼロクリア（アンマウント時）。</summary>
        public void Dispose()
        {
            lock (_fileKeyLock)
            {
                _fileKeyDisposed = true;
                _fileKey?.Dispose();
                if (_fileSalt is not null) CryptographicOperations.ZeroMemory(_fileSalt);
                _fileKey = null;
                _fileSalt = null;
            }
        }
    }

    // ---- 内部クラス: ファイル一覧 TTL キャッシュ ----


    // A brief RAM-only cache for path attributes. Never use it to identify a
    // write, a move, a delete, or to choose the version of data to read.
    internal sealed class OrdinaryInfoCache(TimeProvider? time = null)
    {
        private static readonly TimeSpan Lifetime = TimeSpan.FromMilliseconds(500);
        private const int Capacity = 128;
        private readonly TimeProvider _time = time ?? TimeProvider.System;
        private readonly object _sync = new();
        private readonly Dictionary<string, (FileMetadata Metadata, long Started)> _entries = new(StringComparer.Ordinal);
        private long _generation;

        public bool TryGet(string path, out FileMetadata? metadata, out long generation, out long started)
        {
            lock (_sync)
            {
                generation = _generation;
                started = _time.GetTimestamp();
                if (_entries.TryGetValue(path, out var entry))
                {
                    if (_time.GetElapsedTime(entry.Started, started) < Lifetime)
                    {
                        metadata = entry.Metadata;
                        return true;
                    }
                    _entries.Remove(path);
                }

                metadata = null;
                return false;
            }
        }

        public void Publish(string path, FileMetadata metadata, long generation, long started)
        {
            lock (_sync)
            {
                if (generation != _generation || _time.GetElapsedTime(started) >= Lifetime) return;
                if (_entries.TryGetValue(path, out var previous) && previous.Started > started) return;
                if (_entries.Count >= Capacity && !_entries.ContainsKey(path)) _entries.Clear();
                _entries[path] = (metadata, started);
            }
        }

        public void Invalidate()
        {
            lock (_sync)
            {
                _generation++;
                _entries.Clear();
            }
        }
    }

    internal sealed class ListingCache
    {
        private List<(string FileId, string PlainName, FileInformation Info)>? _entries;
        private DateTime _expiresAt;
        private readonly TimeSpan _ttl = TimeSpan.FromSeconds(5);
        private readonly object _lock = new();

        public bool TryGet(out List<(string FileId, string PlainName, FileInformation Info)> entries)
        {
            lock (_lock)
            {
                if (_entries is not null && DateTime.UtcNow < _expiresAt)
                {
                    entries = _entries;
                    return true;
                }
                entries = null!;
                return false;
            }
        }

        public void Set(List<(string FileId, string PlainName, FileInformation Info)> entries)
        {
            lock (_lock)
            {
                _entries = entries;
                _expiresAt = DateTime.UtcNow + _ttl;
            }
        }

        public void Invalidate()
        {
            lock (_lock)
            {
                _entries = null;
            }
        }
    }

    // ---- 内部クラス: 書き込みバッファ ----

    // ---- 内部クラス: 書き込み状態（チャンクベース差分保存） ----

    internal abstract class WriteState
    {
        public string PlainName { get; protected set; }
        // 上書き時の旧ファイルID（E2EE は fileId、非E2EE は plainName または null）。
        // setter を公開しているのは新規 E2EE ファイルの persist 成功後に派生クラスが
        // 「既存ファイル」へ昇格できるようにするため（E2eeChunkWriteState.PromoteToExisting）。
        public string? ExistingFileId { get; protected set; }
        protected readonly CistaNasFileSystem Fs;
        public long DeclaredSize = -1; // SetEndOfFile で指定されたサイズ

        /// <summary>
        /// CREATE_ALWAYS / TRUNCATE_EXISTING で既存ファイルを切り詰めて開いたか。
        /// true の場合、旧サーバー内容はすべて無効（オープン時点で論理的にゼロ）。
        /// 以降の SetEndOfFile(N) が DeclaredSize を上書きしても、旧内容を [0,N) に
        /// 復活させてはならない（round 6: SetEndOfFile が SetDeclaredSize(0) を
        /// 上書きし、truncated ファイルに旧内容の先頭 N バイトが残る缺陷）。
        /// </summary>
        public bool TruncatedAtOpen { get; internal set; }

        // 未永続化操作数。Gate 保護。Write / SetDeclaredSize で増加し、アップロードの
        // スナップショット時に取り込む（0 にリセット）。アップロード中の新規書き込みは
        // 再び増加するため、完了時に誤って「永続化済み」として潰されない。
        private int _pendingOps;
        public bool HasPending => Volatile.Read(ref _pendingOps) > 0;

        /// <summary>
        /// 同一ハンドル内の操作を直列化するゲート。Dokan は同一ハンドルへ並列コールバック
        /// （overlapped 書き込み、別スレッドからの FlushFileBuffers / Cleanup と Write の競合）を
        /// ディスパッチし得るため、書き込みバッファ（_ranges / _dirtyChunks）へのアクセスは
        /// このゲートで直列化する。ゲート保持中に await するため SemaphoreSlim を使う。
        /// ゲート保持中のメソッドから再取得しないこと（再入不可）。
        /// ネットワークアップロード（persist）はこのゲートを保持しない
        /// （UploadWriteState がスナップショット → ゲート解放 → アップロード → 再取得の順で行う）。
        /// </summary>
        public readonly SemaphoreSlim Gate = new(1, 1);

        /// <summary>
        /// 同一 WriteState の persist（ネットワークアップロード）を直列化するゲート。
        /// バッファゲート（Gate）とは別系統: Gate は保持しない状態で取得するためデッドロックしない。
        /// overlapped WriteFile の write-through と FlushFileBuffers / Cleanup の同時 persist が
        /// revision やリースで競合するのを防ぐ。
        /// ファイルシステム全体のゲートにはしない — 無関係なファイルの persist まで
        /// 阻塞され、Dokan の IRP タイムアウト（MountService の options.TimeOut = 10s）に達する。
        /// また進行中 persist のスナップショット後は HasPending が false になるため、
        /// Cleanup / 再 persist の「永続化済み判定」は必ずこのゲート取得後に行う
        /// （取得前に行うと Cleanup がアップロード中のバッファを Dispose してしまう）。
        /// ロック順序: PersistGate → Gate（UploadWriteState → 各 Upload* の Gate 取得のみ）。
        /// </summary>
        public readonly SemaphoreSlim PersistGate = new(1, 1);

        protected WriteState(CistaNasFileSystem fs, string plainName, string? existingFileId)
        {
            Fs = fs;
            PlainName = plainName;
            ExistingFileId = existingFileId;
        }

        public abstract long CurrentSize { get; }
        public abstract void Write(byte[] data, int dataOffset, int count, long fileOffset);
        public abstract void SetDeclaredSize(long size);

        /// <summary>Gate 保持中に呼ぶ。未永続化としてマークする。</summary>
        protected void MarkPending() => _pendingOps++;

        /// <summary>Gate 保持中に呼ぶ。スナップショット時点までの未永続化分を取り込む（アップロード対象にする）。</summary>
        internal void TakePending() => _pendingOps = 0;

        /// <summary>Gate 保持中に呼ぶ。アップロード失敗時に未永続化へ戻す。</summary>
        internal void RestorePending() => _pendingOps++;

        /// <summary>機密データ（ファイルキー、平文チャンク等）をゼロクリア。Cleanup 時に Gate 保持中で呼ぶ。</summary>
        public virtual void Dispose() { }
    }

    // 非 E2EE: 汚れたバイト範囲を記録し、Cleanup で PATCH（部分書き込み）する。RMW 不要（サーバー AesXtsStream が処理）。
    internal sealed class PlainRangeWriteState : WriteState
    {
        private readonly List<(long Offset, byte[] Data)> _ranges = new();
        private long _maxWritten;
        private readonly long _existingLength;
        private long _preservedLength;
        private long _truncateVersion, _uploadTruncateVersion;
        private long _trimDuringUpload = long.MaxValue;
        private bool _uploadInProgress;

        public PlainRangeWriteState(CistaNasFileSystem fs, string plainName, string? existingFileId, long existingLength = 0)
            : base(fs, plainName, existingFileId)
        {
            _existingLength = existingLength;
            PersistedLength = existingLength;
            _preservedLength = existingLength;
            // Creating the file is pending work even when no bytes are written.
            if (existingFileId is null)
                MarkPending();
        }

        public IReadOnlyList<(long Offset, byte[] Data)> Ranges => _ranges;

        /// <summary>ハンドル開始時点のサーバー上のファイル長（切り詰め判定用）。</summary>
        public long ExistingLength => _existingLength;

        /// <summary>直近の persist で確認済みのサーバー上のファイル長（Gate 保護で更新）。</summary>
        internal long PersistedLength { get; set; }
        internal long PreservedLength => _preservedLength;
        // Protected by PersistGate. A retry/close on the same stale handle
        // must not acquire a fresh generation and silently override a conflict.
        internal bool ReplacementConflicted { get; set; }
        internal Guid? EntryId { get; set; }

        // Caller owns PersistGate and Gate. No old name can be uploaded on
        // this handle once the server has published the move.
        internal void RebindAfterMove(string path, Guid entryId)
        {
            PlainName = ExistingFileId = path;
            EntryId = entryId;
        }

        public override long CurrentSize
        {
            get
            {
                // SetEndOfFile が指定されている場合は切り詰めを優先する。
                // _maxWritten は SetDeclaredSize でクランプ済みのため、ここでの Max が
                // 「切り詰め後の追記（write past EOF）」由来だけになる。
                if (DeclaredSize >= 0) return Math.Max(DeclaredSize, _maxWritten);
                return Math.Max(_maxWritten, PersistedLength);
            }
        }

        public override void Write(byte[] data, int dataOffset, int count, long fileOffset)
        {
            if (count <= 0) return;
            byte[] copy = new byte[count];
            Buffer.BlockCopy(data, dataOffset, copy, 0, count);
            _ranges.Add((fileOffset, copy));
            MarkPending();
            long end = fileOffset + count;
            if (end > _maxWritten) _maxWritten = end;
        }

        public override void SetDeclaredSize(long size)
        {
            if (size >= 0 && size < CurrentSize)
            {
                _preservedLength = Math.Min(_preservedLength, size);
                _truncateVersion++;
                if (_uploadInProgress) _trimDuringUpload = Math.Min(_trimDuringUpload, size);
                TrimRanges(_ranges, size);
            }
            DeclaredSize = size;
            MarkPending();
            // grow / shrink 両方を反映する。shrink を無視すると、同一ハンドル内の
            // 先行書き込み（_maxWritten）が DeclaredSize を上書きし、SetEndOfFile の
            // 切り詰めが CurrentSize → persist の全経路で無音に無視される。
            if (size >= 0) _maxWritten = size;
        }

        // 平文バッファをゼロクリア
        // 注: Gate は Dispose しない（Cleanup が Release 済みであることを前提とする。
        // 破棄済みゲートへの Release は ObjectDisposedException を起こすため、
        // ゲート自体は解放せず GC に任せる。SemaphoreSlim は待機ハンドルを
        // 使わない限りアンマネージリソースを持たないためリークはない）。
        public override void Dispose()
        {
            ZeroAndClearRanges();
        }

        /// <summary>
        /// Gate 保持中に呼ぶ。未永続化レンジをアップロードへ引き抜く（参照を返し、リストからは除去する）。
        /// 除去しておくことでゲート解放後のアップロード中も、新規 Write が安全に新しいレンジを追加できる。
        /// アップロード失敗時は <see cref="RollbackRangeUpload"/> で戻す。
        /// </summary>
        internal List<(long Offset, byte[] Data)> TakeRangesForUpload()
        {
            _uploadInProgress = true;
            _uploadTruncateVersion = _truncateVersion;
            _trimDuringUpload = long.MaxValue;
            var taken = new List<(long, byte[])>(_ranges);
            _ranges.Clear();
            TakePending();
            return taken;
        }

        /// <summary>Gate 保持中に呼ぶ。アップロード済みレンジの平文を解放する（ゼロクリア）。</summary>
        internal void CompleteRangeUpload(List<(long Offset, byte[] Data)> taken, long persistedLength)
        {
            foreach (var (_, data) in taken)
                CryptographicOperations.ZeroMemory(data);
            _uploadInProgress = false;
            _preservedLength = _uploadTruncateVersion == _truncateVersion
                ? persistedLength : Math.Min(_preservedLength, persistedLength);
            PersistedLength = persistedLength;
            ExistingFileId = PlainName;
            TruncatedAtOpen = false;
        }

        /// <summary>Gate 保持中に呼ぶ。アップロード失敗: レンジを未永続化としてバッファへ戻す。</summary>
        internal void RollbackRangeUpload(List<(long Offset, byte[] Data)> taken)
        {
            TrimRanges(taken, _trimDuringUpload);
            _uploadInProgress = false;
            _ranges.InsertRange(0, taken);
            RestorePending();
        }

        private static void TrimRanges(List<(long Offset, byte[] Data)> ranges, long length)
        {
            for (int i = ranges.Count - 1; i >= 0; i--)
            {
                var (offset, data) = ranges[i];
                if (offset >= length)
                {
                    CryptographicOperations.ZeroMemory(data);
                    ranges.RemoveAt(i);
                }
                else if (data.Length > length - offset)
                {
                    byte[] kept = data.AsSpan(0, checked((int)(length - offset))).ToArray();
                    CryptographicOperations.ZeroMemory(data);
                    ranges[i] = (offset, kept);
                }
            }
        }

        private void ZeroAndClearRanges()
        {
            foreach (var (_, data) in _ranges)
                CryptographicOperations.ZeroMemory(data);
            _ranges.Clear();
        }
    }

    // E2EE: 汚れたチャンクを RMW（既存チャンク DL→復号→部分更新）で追跡し、Cleanup で汚れたチャンクだけ差分上書きする。
    internal sealed class E2eeChunkWriteState : WriteState
    {
        private readonly Dictionary<int, byte[]> _dirtyChunks = new();
        private long _maxWritten;
        private byte[]? _existingFileSalt;
        private byte[]? _existingFileKey;
        private int _existingChunkCount;
        private long _existingPlainLength;
        private long _existingContentGeneration;
        private long _preservedLength;
        private long _truncateVersion, _uploadTruncateVersion;
        // crypto format v2: 既存チャンク復号に使う鍵 epoch（0 = v1）と volumeId（AAD bind 用）
        private int _existingFileKeyEpoch;
        private string? _existingVolumeId;
        private Timer? _leaseRenewal;

        public E2eeChunkWriteState(CistaNasFileSystem fs, string plainName, string? existingFileId)
            : base(fs, plainName, existingFileId)
        {
            if (existingFileId is not null)
            {
                string leaseToken = fs._api.AcquireWriteLeaseAsync(fs._volumeName, existingFileId).GetAwaiter().GetResult();
                try
                {
                    var cache = fs.GetOrCreateCache(existingFileId);
                    if (cache is null)
                        throw new IOException("既存E2EEファイルのメタデータを取得できませんでした。");

                    _existingChunkCount = cache.ChunkCount;
                    _existingPlainLength = cache.PlainLength;
                    _existingContentGeneration = cache.ContentGeneration;
                    _preservedLength = cache.PlainLength;
                    _existingFileKeyEpoch = cache.KeyEpoch;
                    _existingVolumeId = fs.VolumeIdString;
                    if (cache.TryGetFileKey(out var key, out var salt))
                    {
                        _existingFileKey = key;
                        _existingFileSalt = salt;
                    }
                    else if (cache.KeyEpoch >= 1)
                    {
                        // v2: WrappedFileKey を GroupKey でアンラップした per-file DEK で RMW する。
                        // 部分更新のRMWには既存鍵が必須。取得失敗を新規チャンク扱いすると
                        // 未変更部分をゼロで上書きするため、書き込み開始自体を失敗させる。
                        _existingFileKey = fs.UnwrapFileKeyV2(cache);
                        if (_existingChunkCount > 0)
                        {
                            var (enc0, _, _) = fs._api.DownloadChunkAsync(fs._volumeName, existingFileId, 0,
                                contentGeneration: _existingContentGeneration).GetAwaiter().GetResult();
                            try
                            {
                                if (enc0.Length <= E2eeCrypto.SaltSize)
                                    throw new InvalidDataException("既存E2EEファイルの先頭チャンクが不正です。");
                                var salt0 = new byte[E2eeCrypto.SaltSize];
                                Buffer.BlockCopy(enc0, 0, salt0, 0, E2eeCrypto.SaltSize);
                                _existingFileSalt = salt0;
                            }
                            finally { CryptographicOperations.ZeroMemory(enc0); }
                        }
                        else
                        {
                            // 旧クライアントが空ファイルを ChunkCount=0 で確定したカタログとの互換性。
                            // 次回保存時に新しいsaltを持つ空chunk 0を作り、現行形式へ移行する。
                            _existingFileSalt = E2eeCrypto.GenerateFileSalt();
                        }
                        cache.SetFileKey(_existingFileKey, _existingFileSalt);
                    }
                    else if (_existingChunkCount > 0)
                    {
                        // 部分更新のRMWには既存鍵が必須。取得失敗を新規チャンク扱いすると
                        // 未変更部分をゼロで上書きするため、書き込み開始自体を失敗させる。
                        var (enc0, _, _) = fs._api.DownloadChunkAsync(fs._volumeName, existingFileId, 0,
                            contentGeneration: _existingContentGeneration).GetAwaiter().GetResult();
                        try
                        {
                            if (enc0.Length <= E2eeCrypto.SaltSize)
                                throw new InvalidDataException("既存E2EEファイルの先頭チャンクが不正です。");

                            var salt0 = new byte[E2eeCrypto.SaltSize];
                            Buffer.BlockCopy(enc0, 0, salt0, 0, E2eeCrypto.SaltSize);
                            _existingFileKey = E2eeCrypto.DeriveFileKey(fs._masterKey!.Buffer, salt0);
                            _existingFileSalt = salt0;
                        }
                        finally { CryptographicOperations.ZeroMemory(enc0); }
                        cache.SetFileKey(_existingFileKey, _existingFileSalt);
                    }
                    else
                    {
                        // 旧クライアントが空ファイルを ChunkCount=0 で確定したカタログとの互換性。
                        // 次回保存時に新しいsaltを持つ空chunk 0を作り、現行形式へ移行する。
                        _existingFileSalt = E2eeCrypto.GenerateFileSalt();
                        _existingFileKey = E2eeCrypto.DeriveFileKey(fs._masterKey!.Buffer, _existingFileSalt);
                        cache.SetFileKey(_existingFileKey, _existingFileSalt);
                    }

                    WriteLeaseToken = leaseToken;
                    StartLeaseRenewal(leaseToken);
                }
                catch
                {
                    if (_existingFileKey is not null) CryptographicOperations.ZeroMemory(_existingFileKey);
                    if (_existingFileSalt is not null) CryptographicOperations.ZeroMemory(_existingFileSalt);
                    try { fs._api.ReleaseWriteLeaseAsync(fs._volumeName, existingFileId, leaseToken).GetAwaiter().GetResult(); }
                    catch { }
                    throw;
                }
            }
        }

        public IReadOnlyDictionary<int, byte[]> DirtyChunks => _dirtyChunks;
        public byte[]? ExistingFileSalt => _existingFileSalt;
        public byte[]? ExistingFileKey => _existingFileKey;
        public int ExistingChunkCount => _existingChunkCount;
        public long ExistingPlainLength => _existingPlainLength;
        internal long ExistingContentGeneration => _existingContentGeneration;
        internal long PreservedLength => _preservedLength;
        /// <summary>crypto format v2: 既存チャンク復号に使う鍵 epoch（0 = v1）。RMW 用。</summary>
        public int ExistingFileKeyEpoch => _existingFileKeyEpoch;
        /// <summary>crypto format v2: volumeId（チャンク AAD bind 用）。v1 では null。</summary>
        public string? ExistingVolumeId => _existingVolumeId;
        public string? WriteLeaseToken { get; private set; }

        /// <summary>
        /// CREATE_ALWAYS / TRUNCATE_EXISTING で既存ファイルを切り詰めて開いた。
        /// 既存チャンクをすべて無効化する（_existingChunkCount / _existingPlainLength を 0 に）。
        /// 以降の SetEndOfFile(N) は「空ファイルを N へ拡張」を意味し、旧サーバー内容を
        /// [0,N) に復活させてはならない。fileSalt / fileKey は差分保存（UploadE2eeDiff）の
        /// 暗号化に必要なため保持する。
        /// </summary>
        public void MarkTruncatedAtOpen()
        {
            _existingChunkCount = 0;
            _existingPlainLength = 0;
            _preservedLength = 0;
            SetDeclaredSize(0);
        }

        /// <summary>
        /// persist 開始時（PersistGate 保持中・Gate 非保持）に呼ぶ。書き込みリースが未取得なら
        /// 取得して更新タイマーを開始する。handle-open で既存ファイルとして生成された場合は
        /// ctor で取得済みのためそのまま返す。新規ファイルの persist 成功後に昇格した状態は
        /// 初期リースを persist の finally で解放済みのため、ここで改めて取得する
        /// （昇格時に取得すると、リース取得失敗が「成功済み persist の失敗」扱いになってしまう）。
        /// </summary>
        internal string EnsureWriteLease()
        {
            if (WriteLeaseToken is not null) return WriteLeaseToken;
            string token = Fs._api.AcquireWriteLeaseAsync(Fs._volumeName, ExistingFileId!).GetAwaiter().GetResult();
            WriteLeaseToken = token;
            StartLeaseRenewal(token);
            return token;
        }

        private void StartLeaseRenewal(string token)
        {
            _leaseRenewal?.Dispose();
            _leaseRenewal = new Timer(_ =>
            {
                try { Fs._api.RenewWriteLeaseAsync(Fs._volumeName, ExistingFileId!, token).GetAwaiter().GetResult(); }
                catch { /* 次の保存時にサーバーが期限切れを返す */ }
            }, null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        }

        /// <summary>
        /// Gate 保持中に呼ぶ。新規ファイルの persist 成功後、同一ハンドルでの次回 persist が
        /// 再び新規作成（CreateFile + 全チャンク再アップロード。永続化済みチャンクは解放済みのため
        /// 実質全ゼロ上書き）しないよう「既存ファイル」状態へ昇格する。
        /// </summary>
        internal void PromoteToExisting(string fileId, byte[] fileKey, byte[] fileSalt, int keyEpoch,
            string? volumeId, int chunkCount, long plainLength, long contentGeneration)
        {
            ExistingFileId = fileId;
            _existingChunkCount = chunkCount;
            _existingPlainLength = plainLength;
            _existingContentGeneration = contentGeneration;
            // 呼び出し元の finally で fileKey（dek）がゼロ化されるため複製する。
            // fileSalt は所有権ごと渡す（Dispose でゼロクリアされる）。
            _existingFileKey = (byte[])fileKey.Clone();
            _existingFileSalt = fileSalt;
            _existingFileKeyEpoch = keyEpoch;
            _existingVolumeId = volumeId;
        }

        internal void SetContentGeneration(long generation)
            => _existingContentGeneration = generation;

        public override long CurrentSize
        {
            get
            {
                // SetEndOfFile が指定されている場合は切り詰めを優先する（PlainRangeWriteState と同じ規約）。
                if (DeclaredSize >= 0) return Math.Max(DeclaredSize, _maxWritten);
                return Math.Max(_maxWritten, ExistingFileId is not null ? _existingPlainLength : 0);
            }
        }

        public override void Write(byte[] data, int dataOffset, int count, long fileOffset)
        {
            if (count <= 0) return;
            int chunkSize = Fs._chunkSize;
            long endOffset = fileOffset + count;
            int startChunk = (int)(fileOffset / chunkSize);
            int endChunk = (int)((endOffset - 1) / chunkSize);

            for (int ci = startChunk; ci <= endChunk; ci++)
            {
                long chunkStart = (long)ci * chunkSize;
                byte[] chunk = GetOrLoadChunk(ci);
                long relStart = Math.Max(0, fileOffset - chunkStart);
                // 書き込みが及ぶチャンク内の終端。既存末尾チャンク（短い）をまたぐ追記では
                // チャンクバッファを書き込み終端まで拡張する（隙間はゼロ = sparse セマンティクス）。
                // 拡張しないと relEnd が旧チャンク長に抑えられ copyLen=0 になり、
                // 追記データが PrepareForPersist のゼロ埋めで消失する。
                long relEnd = Math.Min(chunkSize, endOffset - chunkStart);
                if (relEnd > chunk.Length)
                {
                    byte[] expanded = ResizeChunk(chunk, (int)relEnd);
                    CryptographicOperations.ZeroMemory(chunk);
                    chunk = expanded;
                }
                int copyLen = (int)(relEnd - relStart);
                long srcStart = Math.Max(0, chunkStart - fileOffset);
                Buffer.BlockCopy(data, dataOffset + (int)srcStart, chunk, (int)relStart, copyLen);
                _dirtyChunks[ci] = chunk;
                MarkPending();
                _touchedDuringUpload.Add(ci);
            }
            if (endOffset > _maxWritten) _maxWritten = endOffset;
        }

        public override void SetDeclaredSize(long size)
        {
            if (size >= 0 && size < CurrentSize)
            {
                _preservedLength = Math.Min(_preservedLength, size);
                _truncateVersion++;
                foreach (var (ci, chunk) in _dirtyChunks.ToArray())
                {
                    int kept = (int)Math.Min(chunk.Length, Math.Max(0, size - (long)ci * Fs._chunkSize));
                    if (kept == chunk.Length) continue;
                    _touchedDuringUpload.Add(ci);
                    if (kept == 0) _dirtyChunks.Remove(ci);
                    else _dirtyChunks[ci] = chunk.AsSpan(0, kept).ToArray();
                    CryptographicOperations.ZeroMemory(chunk);
                }
            }
            DeclaredSize = size;
            MarkPending();
            // grow / shrink 両方を反映する（PlainRangeWriteState と同じ規約）。
            if (size >= 0) _maxWritten = size;
        }

        // このハンドルが所有する鍵・salt・平文チャンクをゼロクリア。
        public override void Dispose()
        {
            _leaseRenewal?.Dispose();
            if (ExistingFileId is not null && WriteLeaseToken is not null)
            {
                try { Fs._api.ReleaseWriteLeaseAsync(Fs._volumeName, ExistingFileId, WriteLeaseToken).GetAwaiter().GetResult(); }
                catch { /* 異常終了時はサーバー側の期限切れで回収する */ }
            }
            if (_existingFileSalt is not null) CryptographicOperations.ZeroMemory(_existingFileSalt);
            if (_existingFileKey is not null) CryptographicOperations.ZeroMemory(_existingFileKey);
            ZeroAndClearDirtyChunks();
            // Gate は Dispose しない（PlainRangeWriteState.Dispose のコメント参照）。
        }

        /// <summary>
        /// サーバーへの永続化が完了したダーティチャンクを解放し、既存状態を永続化後のものへ進める（ゼロクリア）。
        /// 保持し続けると WriteFile のたびに全蓄積チャンクが再送（+ revision 取分の
        /// 追加 HTTP）され転送量が O(N²) に膨らむため、差分アップロード成功後に呼ぶ。
        /// 以降の RMW は GetOrLoadChunk がサーバーから最新を再取得するため正しさは維持される。
        /// </summary>
        /// <remarks>
        /// <paramref name="persistedChunkCount"/> / <paramref name="persistedPlainLength"/> は
        /// FinalizeFile で確定したサーバー状態。ここで既存状態を進めないと、このハンドル内で
        /// 追記アップロードしたチャンクが「未存在」扱いになり、次の persist で
        /// PrepareForPersist / GetOrLoadChunk が全ゼロバッファを作って永続化データを
        /// ゼロで上書きする（無音のデータロス）。
        /// </remarks>
        public void ClearPersistedChunks(int persistedChunkCount, long persistedPlainLength)
        {
            ZeroAndClearDirtyChunks();
            _existingChunkCount = persistedChunkCount;
            _existingPlainLength = persistedPlainLength;
            _preservedLength = persistedPlainLength;
        }

        /// <summary>アップロード中に書き換えられたチャンクインデックス（Gate 保護）。
        /// 完了時に「アップロード済みだが未追記 → 除去できるクローン」の判定に使う。</summary>
        private readonly HashSet<int> _touchedDuringUpload = new();

        /// <summary>
        /// Gate 保持中に呼ぶ。ダーティチャンクをアップロードへ引き抜く。
        /// dict の各エントリを同一内容のクローンと置き換えることで、ゲート解放後のアップロード中に
        /// WriteFile がバッファへ追記しても、暗号化対象のオリジナルバッファが破壊されない。
        /// 長さ確定時に不要となるチャンク（index ≥ <paramref name="chunkCount"/>）も
        /// スナップショットに含め、確定時に解放する。切り詰め済みのバイトは
        /// SetDeclaredSize で破棄しており、保存失敗時にも復活させない。
        /// </summary>
        internal List<(int ChunkIndex, byte[] Original)> TakeDirtyChunksForUpload(int chunkCount)
        {
            _uploadTruncateVersion = _truncateVersion;
            var result = new List<(int, byte[])>();
            _touchedDuringUpload.Clear();
            foreach (int ci in _dirtyChunks.Keys.OrderBy(ci => ci))
            {
                byte[] original = _dirtyChunks[ci];
                _dirtyChunks[ci] = (byte[])original.Clone();
                result.Add((ci, original));
            }
            TakePending();
            return result;
        }

        /// <summary>
        /// Gate 保持中に呼ぶ。永続化成功後: オリジナルを解放し、アップロード中に追い越し書き込み
        /// されていないチャンク（= アップロード内容と同一のクローン）を除去して、既存状態を
        /// FinalizeFile で確定したサーバー状態へ進める。保持し続けると次の書き込みで
        /// 全蓄積チャンクが再送（O(N²)）になるため。
        /// </summary>
        internal void CompleteChunkUpload(int chunkCount, long plainLength, List<(int ChunkIndex, byte[] Original)> snapshot)
        {
            foreach (var (_, original) in snapshot)
                CryptographicOperations.ZeroMemory(original);
            foreach (var (ci, _) in snapshot)
            {
                // アップロード中の書き込みで触れられたチャンクはサーバーより新しいため保持する
                if (_touchedDuringUpload.Contains(ci)) continue;
                if (_dirtyChunks.Remove(ci, out var stale))
                    CryptographicOperations.ZeroMemory(stale);
            }
            _touchedDuringUpload.Clear();
            _existingChunkCount = chunkCount;
            _existingPlainLength = plainLength;
            _preservedLength = _uploadTruncateVersion == _truncateVersion
                ? plainLength : Math.Min(_preservedLength, plainLength);
        }

        /// <summary>
        /// Gate 保持中に呼ぶ。アップロード失敗: dict にはスナップショット時点の内容（＋以降の追記）を
        /// 持つクローンが残っているため、オリジナルの解放と未永続化マークのみでよい。
        /// </summary>
        internal void RollbackChunkUpload(List<(int ChunkIndex, byte[] Original)> snapshot)
        {
            foreach (var (_, original) in snapshot)
                CryptographicOperations.ZeroMemory(original);
            RestorePending();
        }

        private void ZeroAndClearDirtyChunks()
        {
            foreach (var (_, chunk) in _dirtyChunks)
                CryptographicOperations.ZeroMemory(chunk);
            _dirtyChunks.Clear();
        }

        private byte[] GetOrLoadChunk(int ci)
        {
            if (_dirtyChunks.TryGetValue(ci, out var cached)) return cached;

            int chunkSize = Fs._chunkSize;
            // 既存チャンク: DL + 復号（末尾保持のため RMW）
            if (ExistingFileId is not null && ci < _existingChunkCount && (long)ci * chunkSize < _preservedLength
                && _existingFileKey is not null && _existingFileSalt is not null)
            {
                byte[] chunk = Fs.LoadPlainChunkForWrite(ExistingFileId, ci, _existingFileKey, _existingFileSalt,
                    _existingFileKeyEpoch, _existingVolumeId, _existingContentGeneration);
                // SetEndOfFile で切り詰め宣言中の場合、宣言サイズ以降の旧サーバー内容を
                // バッファへ取り込まない。取り込むと切り詰め後の拡張書き込み（RMW）で
                // 切り詰め点〜書き込み位置の隙間に旧内容が復活する
                // （truncate-then-extend のセマンティクスでは隙間はゼロ）。
                if (_preservedLength < _existingPlainLength)
                {
                    long preserved = Math.Max(0, _preservedLength - (long)ci * chunkSize);
                    if (preserved < chunk.Length)
                        Array.Clear(chunk, (int)preserved, chunk.Length - (int)preserved);
                }
                return chunk;
            }
            // 新規チャンク: chunkSize のゼロ
            return new byte[chunkSize];
        }

        public void PrepareForPersist()
        {
            long targetLength = CurrentSize;
            int targetChunkCount = E2eeCrypto.ComputeChunkCount(targetLength, Fs._chunkSize);

            for (int ci = 0; ci < targetChunkCount; ci++)
            {
                int desiredLength = (int)Math.Min(Fs._chunkSize,
                    Math.Max(0, targetLength - (long)ci * Fs._chunkSize));
                long oldRemaining = _existingPlainLength - (long)ci * Fs._chunkSize;
                int oldLength = ci < _existingChunkCount
                    ? (int)Math.Min(Fs._chunkSize, Math.Max(0, oldRemaining))
                    : -1;

                if (_dirtyChunks.TryGetValue(ci, out var dirty))
                {
                    if (dirty.Length != desiredLength)
                    {
                        byte[] resized = ResizeChunk(dirty, desiredLength);
                        CryptographicOperations.ZeroMemory(dirty);
                        _dirtyChunks[ci] = resized;
                    }
                    continue;
                }

                if (ci >= _existingChunkCount)
                {
                    _dirtyChunks[ci] = new byte[desiredLength];
                }
                else if (oldLength != desiredLength || _preservedLength < (long)ci * Fs._chunkSize + desiredLength)
                {
                    byte[] existing = GetOrLoadChunk(ci);
                    _dirtyChunks[ci] = ResizeChunk(existing, desiredLength);
                    CryptographicOperations.ZeroMemory(existing);
                }
            }
        }
    }

    // ====================================================================
    // IDokanOperations 実装
    // ====================================================================

    private readonly object _plainShareSync = new();
    private readonly Dictionary<object, (string Path, FileShare Share)> _plainShares = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<string> _plainMoving = new(StringComparer.OrdinalIgnoreCase);

    private bool RegisterPlainShare(object context, string name, FileShare share)
    {
        var path = OrdinaryPath(name);
        lock (_plainShareSync)
        {
            if (_plainMoving.Contains(path)) return false;
            _plainShares.Add(context, (path, share));
            return true;
        }
    }

    private bool ReservePlainMove(string source, string destination, object? owner)
    {
        lock (_plainShareSync)
        {
            if (_plainMoving.Contains(source) || _plainMoving.Contains(destination)
                || _plainShares.Any(e => !ReferenceEquals(e.Key, owner)
                    && (StringComparer.OrdinalIgnoreCase.Equals(e.Value.Path, source)
                        || StringComparer.OrdinalIgnoreCase.Equals(e.Value.Path, destination))
                    && (e.Value.Share & FileShare.Delete) == 0))
                return false;
            _plainMoving.Add(source);
            _plainMoving.Add(destination);
            return true;
        }
    }

    private void ReleasePlainMove(string source, string destination)
    {
        lock (_plainShareSync) { _plainMoving.Remove(source); _plainMoving.Remove(destination); }
    }

    private void MovePlainShare(object original, object moved, string path)
    {
        lock (_plainShareSync)
            if (_plainShares.Remove(original, out var prior)) _plainShares[moved] = (path, prior.Share);
    }

    private void ReleasePlainShare(object? context)
    {
        if (context is not null)
            lock (_plainShareSync) _plainShares.Remove(context);
    }

    public void Cleanup(string fileName, IDokanFileInfo info)
    {
        var context = info.Context;
        try
        {
            if (context is E2eeReadHandle encrypted)
            {
                info.Context = null;
                encrypted.Dispose();
            }
            else CleanupCore(info);
        }
        finally { if (!_isE2ee) ReleasePlainShare(context); }
    }

    private void CleanupCore(IDokanFileInfo info)
    {
        if (info.Context is WriteState ws)
        {
            try
            {
                try
                {
                    // UploadWriteState は Gate 非保持で呼ぶ（内部でゲート管理する）
                    UploadWriteState(ws);
                }
                finally
                {
                    // Dispose（リース解放・タイマー破棄・バッファゼロ化）と進行中 persist の競合を
                    // 避けるため PersistGate を保持してから Gate を取る
                    // （ロック順序は UploadWriteState と同じ PersistGate → Gate）。
                    ws.PersistGate.Wait();
                    try
                    {
                        // Dispose は Gate 保持中に行う。Release 後に Dispose すると、Cleanup 開始前に
                        // info.Context をキャプチャした Read/Write がゲートを取得した直後に
                        // ゼロ化中・クリア中のバッファ（_ranges / _dirtyChunks / salt）を走査し、
                        // 例外や引き裂かれたデータを返す。
                        ws.Gate.Wait();
                        try
                        {
                            ws.Dispose(); // 機密データ（ファイルキー・平文チャンク）をゼロクリア
                        }
                        finally
                        {
                            // Gate.Release の前に Context を外す（以降の Read/Write がこの WriteState を見ないように）
                            info.Context = null;
                            // Release は Dispose の後。SemaphoreSlim.Dispose は行わない
                            // （待機者を起こさないため、待機中の Read/Write スレッドが永久にブロックする）。
                            ws.Gate.Release();
                        }
                    }
                    finally
                    {
                        ws.PersistGate.Release();
                    }
                }
            }
            catch { /* Cleanup は void なのでエラーを飲む */ }
            finally
            {
                info.Context = null;
            }
        }
    }

    public void CloseFile(string fileName, IDokanFileInfo info)
    {
        if (!_isE2ee) ReleasePlainShare(info.Context);
        if (info.Context is E2eeReadHandle encrypted) encrypted.Dispose();
        if (info.Context is WriteState or PlainReadHandle or E2eeReadHandle)
            info.Context = null;
    }

    public NtStatus CreateFile(string fileName, DokanNet.FileAccess access, FileShare share,
        FileMode mode, FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        // 一覧取得（存在確認）等の一時的失敗を「ファイル無し」へ変換しない。変換すると
        // CreateNew が既存ファイルを黙って上書きし（データロス）、Truncate が存在するのに
        // FileNotFound を返す。フェイルクローズ（InternalError）でアプリにリトライさせる。
        try
        {
            var status = CreateFileCore(fileName, access, share, mode, options, attributes, info);
            if (!_isE2ee && status == DokanResult.Success && info.Context is { } context
                && !RegisterPlainShare(context, fileName, share))
            {
                info.Context = null;
                return DokanResult.SharingViolation;
            }
            return status;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Locked)
        {
            return DokanResult.SharingViolation;
        }
        catch
        {
            return DokanResult.InternalError;
        }
    }

    private NtStatus CreateFileCore(string fileName, DokanNet.FileAccess access, FileShare share,
        FileMode mode, FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        string plainName = fileName.TrimStart('\\');

        if (mode == FileMode.Open || mode == FileMode.OpenOrCreate)
        {
            if (fileName == "\\")
            {
                info.IsDirectory = true;
                return DokanResult.Success;
            }

            // 非E2EE モード: 読み取りはファイルパス、書き込みアクセスは差分保存（PlainRangeWriteState）
            if (!_isE2ee)
            {
                if ((access & (DokanNet.FileAccess.WriteData | DokanNet.FileAccess.GenericWrite)) != 0)
                {
                    var existingPlain = GetExistingPlainEntry(plainName);
                    if (existingPlain is null && mode == FileMode.OpenOrCreate)
                    {
                        // 存在しない → 新規作成。ExistingFileId を plainName のままにすると
                        // UploadPlain が「既存・書込なし・長さ一致」で persist をスキップし、
                        // ファイルが作られない（round 6: CREATE_ALWAYS 新規ファイルの欠落）。
                        info.Context = new PlainRangeWriteState(this, plainName, null);
                    }
                    else
                    {
                        info.Context = new PlainRangeWriteState(this, existingPlain?.Name ?? plainName, plainName, existingPlain?.Length ?? 0) { EntryId = existingPlain?.EntryId };
                    }
                }
                else
                {
                    var entry = (access & (DokanNet.FileAccess.ReadData | DokanNet.FileAccess.GenericRead |
                        DokanNet.FileAccess.Delete | DokanNet.FileAccess.GenericAll)) != 0
                        ? GetExistingPlainEntry(plainName) : null;
                    info.Context = new PlainReadHandle(entry?.Name ?? plainName, entry?.EntryId,
                        entry?.ReadEntityTag is { } tag ? new FileRangeVersion(tag) : null);
                }
                return DokanResult.Success;
            }

            // E2EE モード: fileId で管理
            var fileId = FindFileId(plainName);
            if (fileId is not null)
            {
                // 書き込みアクセスがある場合は上書きモード（チャンク差分保存）
                if ((access & (DokanNet.FileAccess.WriteData | DokanNet.FileAccess.GenericWrite)) != 0)
                {
                    return OpenE2eeWriteHandle(plainName, fileId, info);
                }
                var metadata = GetOrCreateCache(fileId);
                if (metadata is null) return DokanResult.FileNotFound;
                info.Context = new E2eeReadHandle(metadata.CreateReadSnapshot());
                return DokanResult.Success;
            }

            if (mode == FileMode.OpenOrCreate)
            {
                return OpenE2eeWriteHandle(plainName, null, info);
            }

            return DokanResult.FileNotFound;
        }

        if (mode == FileMode.CreateNew)
        {
            // 非E2EE モード: 新規作成（既存なら FileExists — CREATE_NEW の契約。
            // 回帰: 存在チェック無しで上書きしていた round 5 H3。
            // GetExistingPlainLengthOrNull は一覧取得失敗時に例外を投げるため、
            // 一時的ネットワーク障害でフェイルオープン（既存ファイルの黙って上書き）にはならない）
            if (!_isE2ee)
            {
                if (GetExistingPlainLengthOrNull(plainName) is not null)
                    return DokanResult.FileExists;
                info.Context = new PlainRangeWriteState(this, plainName, null);
                return DokanResult.Success;
            }

            // E2EE モード
            var existing = FindFileId(plainName);
            if (existing is not null)
                return DokanResult.FileExists;

            return OpenE2eeWriteHandle(plainName, null, info);
        }

        if (mode == FileMode.Create)
        {
            // Create (CREATE_ALWAYS): オープン時点でサイズ 0 に切り詰める。
            // 回帰 (round 5 H1): 旧実装は既存長を保持して開いていたため、小さいファイルで
            // 上書きすると旧内容の末尾が残り、サイズも旧長のまま報告されていた。
            // TruncatedAtOpen / MarkTruncatedAtOpen により旧サーバー内容はすべて無効化され、
            // 以降の SetEndOfFile(N) でも旧内容が復活しない（round 6）。
            if (!_isE2ee)
            {
                var existingPlain = GetExistingPlainEntry(plainName);
                if (existingPlain is null)
                {
                    // 新規ファイル: ExistingFileId=null で persist が新規作成 PUT を行う
                    var newState = new PlainRangeWriteState(this, plainName, null);
                    newState.SetDeclaredSize(0);
                    info.Context = newState;
                }
                else
                {
                    var created = new PlainRangeWriteState(this, existingPlain.Name, existingPlain.Name, existingPlain.Length)
                    {
                        TruncatedAtOpen = true,
                        EntryId = existingPlain.EntryId,
                    };
                    created.SetDeclaredSize(0);
                    info.Context = created;
                }
                return DokanResult.Success;
            }

            // E2EE モード: 旧IDを保持（差分上書き時は維持、新規作成時は Cleanup で削除）
            var existing = FindFileId(plainName);
            NtStatus createStatus = OpenE2eeWriteHandle(plainName, existing, info);
            if (createStatus == DokanResult.Success && info.Context is E2eeChunkWriteState createdE2ee)
            {
                if (existing is not null)
                    createdE2ee.MarkTruncatedAtOpen();
                else
                    createdE2ee.SetDeclaredSize(0);
            }
            return createStatus;
        }

        if (mode == FileMode.Truncate)
        {
            // TRUNCATE_EXISTING: 既存ファイルをサイズ 0 で開く。存在しなければ FileNotFound。
            // 回帰 (round 5 H2): 未処理で null Context のまま Success を返していたため、
            // ハンドル経由の書き込みが以降すべて AccessDenied になっていた。
            if (!_isE2ee)
            {
                var existingPlain = GetExistingPlainEntry(plainName);
                if (existingPlain is null) return DokanResult.FileNotFound;
                var truncated = new PlainRangeWriteState(this, existingPlain.Name, existingPlain.Name, existingPlain.Length)
                {
                    TruncatedAtOpen = true,
                    EntryId = existingPlain.EntryId,
                };
                truncated.SetDeclaredSize(0);
                info.Context = truncated;
                return DokanResult.Success;
            }

            var truncFileId = FindFileId(plainName);
            if (truncFileId is null) return DokanResult.FileNotFound;
            NtStatus truncStatus = OpenE2eeWriteHandle(plainName, truncFileId, info);
            if (truncStatus == DokanResult.Success && info.Context is E2eeChunkWriteState truncWs)
                truncWs.MarkTruncatedAtOpen();
            return truncStatus;
        }

        return DokanResult.Success;
    }

    /// <summary>
    /// E2EE 書き込みハンドル用の WriteState を作成して info.Context に設定する。
    /// 書き込みリースの競合 (423 Locked) は SharingViolation として返す。
    /// 未処理の例外を Dokan にそのまま伝えると、利用者には原因不明のエラーとして見える
    /// （Word 等で既に開かれているファイルへの上書きコピーがこれに当たる）。
    /// </summary>
    private NtStatus OpenE2eeWriteHandle(string plainName, string? existingFileId, IDokanFileInfo info)
    {
        try
        {
            info.Context = new E2eeChunkWriteState(this, plainName, existingFileId);
            return DokanResult.Success;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Locked)
        {
            return DokanResult.SharingViolation;
        }
    }

    /// <summary>
    /// 非E2EE: 既存ファイルの平文長を取得（差分保存で末尾保持のため）。存在しなければ null。
    /// 一覧取得の失敗（ネットワーク障害・5xx）は例外のまま伝播する — 失敗を null（= 存在しない）
    /// に変換すると CreateNew / Truncate / Create の存在確認がフェイルオープンになり、
    /// 既存ファイルの黙って上書き（データロス）や偽 FileNotFound を引き起こす（round 6）。
    /// CreateFile 呼び出し元で InternalError へ変換される。
    /// </summary>
    private static string OrdinaryPath(string path) => path.TrimStart('\\', '/').Replace('\\', '/');

    private FileMetadata? GetExistingPlainEntry(string plainName)
    {
        var entries = CistaNasApiClientFiles.ListFilesAsync(_api, _volumeName).GetAwaiter().GetResult();
        var path = OrdinaryPath(plainName);
        return entries.FirstOrDefault(x => string.Equals(x.Name, path, StringComparison.Ordinal))
            ?? entries.FirstOrDefault(x => string.Equals(x.Name, path, StringComparison.OrdinalIgnoreCase));
    }

    private long? GetExistingPlainLengthOrNull(string plainName) => GetExistingPlainEntry(plainName)?.Length;

    /// <summary>書き込み中のハンドル（WriteState）からの読み込み: 書き込みバッファ（dirty）+ 既存をマージして返す。</summary>
    private NtStatus ReadFromWriteState(WriteState ws, byte[] buffer, out int bytesRead, long offset)
    {
        bytesRead = 0;
        try
        {
            int totalRead = Task.Run(async () =>
            {
                // ReadBufferFromWriteStateAsync 内部でダーティバッファへアクセスする際に
                // 短いゲート取得を行う（ネットワーク I/O はゲート非保持）。ゲート保持中に
                // await するため SemaphoreSlim の WaitAsync を使う。
                return await ReadBufferFromWriteStateAsync(ws, buffer, offset);
            }).GetAwaiter().GetResult();

            bytesRead = totalRead;
            return DokanResult.Success;
        }
        catch
        {
            return DokanResult.InternalError;
        }
    }

    /// <summary>
    /// WriteState のバッファ（dirty）+ 既存データをマージして読み出す本体。
    /// ネットワーク I/O（既存チャンク / サーバーレンジの取得）は Gate 非保持で行い、
    /// ダーティバッファの走査・コピーだけ短く Gate で保護する。
    /// これにより同一ハンドルの persist（アップロード）中でも読み取りがブロックされない。
    /// </summary>
    private async Task<int> ReadBufferFromWriteStateAsync(WriteState ws, byte[] buffer, long offset)
    {
        byte[] result = new byte[buffer.Length];
        int filled = 0;

        if (ws is PlainRangeWriteState plain)
        {
            // 既存データ（サーバー Range）を下地にする（ゲート外のネットワーク I/O）。
            // 論理 EOF（CurrentSize）までだけ取得する。EOF 以降の旧サーバー内容は読ませない —
            // persist は DeclaredSize でサーバー側も切り詰めるため、隙間読み取りで旧内容が
            // 復活する非整合（round 5 H4）になる。EOF 以内は write-through persist 済みの
            // 最新サーバー内容が正となる。
            // CREATE_ALWAYS / TRUNCATE_EXISTING で開いたハンドル（TruncatedAtOpen）では
            // 旧サーバー内容自体が無効のため、SetEndOfFile で宣言サイズが変わっても取得しない
            //（round 6: SetEndOfFile が宣言を上書きし旧内容が [0,N) に復活する缺陷）。
            if (plain.ExistingFileId is not null && !plain.TruncatedAtOpen)
            {
                long availForDownload = Math.Min(ws.CurrentSize, plain.PreservedLength) - offset;
                int downloadLen = availForDownload <= 0 ? 0
                    : (int)Math.Min((long)buffer.Length, availForDownload);
                if (downloadLen > 0)
                {
                    // 取得失敗は握りつぶさない。ゼロ埋め成功 read に変換すると RMW 型アプリが
                    // ゼロを書き戻してファイル内容を破壊する（round 6）。例外は
                    // ReadFromWriteState が InternalError に変換しアプリにリトライさせる。
                    var existing = await CistaNasApiClientFiles.DownloadFileRangeAsync(_api, _volumeName, ws.PlainName, offset, downloadLen);
                    int copied = Math.Min(existing.Length, result.Length);
                    Array.Copy(existing, 0, result, 0, copied);
                    filled = copied;
                }
            }
            // dirty ranges で上書き。レンジのデータ配列は追加後に不変だが、リスト自体が
            // persist のスナップショットで入れ替わるため走査は Gate で保護する。
            await plain.Gate.WaitAsync();
            try
            {
                foreach (var (off, data) in plain.Ranges)
                {
                    long overlapStart = Math.Max(off, offset);
                    long overlapEnd = Math.Min(off + data.Length, offset + buffer.Length);
                    if (overlapEnd > overlapStart)
                    {
                        int copyOff = (int)(overlapStart - offset);
                        int srcOff = (int)(overlapStart - off);
                        int copyLen = (int)(overlapEnd - overlapStart);
                        Array.Copy(data, srcOff, result, copyOff, copyLen);
                        filled = Math.Max(filled, copyOff + copyLen);
                    }
                }
            }
            finally
            {
                plain.Gate.Release();
            }
        }
        else if (ws is E2eeChunkWriteState e2ee)
        {
            int chunkSize = _chunkSize;
            int startChunk = (int)(offset / chunkSize);

            // まず Gate でダーティチャンクのコピー（スナップショット）を取り、
            // 以降のダウンロード・復号（ネットワーク I/O）をゲート外で行う。
            var dirtyCopies = new Dictionary<int, byte[]>();
            await e2ee.Gate.WaitAsync();
            try
            {
                for (int ci = startChunk; ; ci++)
                {
                    long chunkStart = (long)ci * chunkSize;
                    if (chunkStart >= offset + buffer.Length) break;
                    if (e2ee.DirtyChunks.TryGetValue(ci, out var dirty))
                        dirtyCopies[ci] = (byte[])dirty.Clone();
                }
            }
            finally
            {
                e2ee.Gate.Release();
            }

            for (int ci = startChunk; filled < buffer.Length; ci++)
            {
                long chunkStart = (long)ci * chunkSize;
                if (chunkStart >= offset + buffer.Length) break;

                byte[] chunk;
                if (dirtyCopies.TryGetValue(ci, out var dirty))
                {
                    chunk = dirty;
                }
                else if (e2ee.ExistingFileId is not null && ci < e2ee.ExistingChunkCount && chunkStart < e2ee.PreservedLength
                         && e2ee.ExistingFileKey is not null && e2ee.ExistingFileSalt is not null)
                {
                    chunk = LoadPlainChunkForWrite(e2ee.ExistingFileId, ci, e2ee.ExistingFileKey,
                        e2ee.ExistingFileSalt, e2ee.ExistingFileKeyEpoch, e2ee.ExistingVolumeId,
                        e2ee.ExistingContentGeneration);
                    // GetOrLoadChunk（RMW 書き込み側）と同じ規約: 切り詰め宣言中は
                    // 宣言サイズ以降の旧サーバー内容をバッファへ取り込まない（round 5 H4）。
                    if (e2ee.PreservedLength < e2ee.ExistingPlainLength)
                    {
                        long preserved = Math.Max(0, e2ee.PreservedLength - chunkStart);
                        if (preserved < chunk.Length)
                            Array.Clear(chunk, (int)preserved, chunk.Length - (int)preserved);
                    }
                }
                else
                {
                    // 新規ファイルのギャップ or 既存超: ゼロチャンク
                    chunk = new byte[chunkSize];
                }

                int copyOff = (int)Math.Max(0, offset - chunkStart);
                int maxCopy = Math.Min(chunk.Length - copyOff, buffer.Length - filled);
                if (copyOff < chunk.Length && maxCopy > 0)
                {
                    Array.Copy(chunk, copyOff, result, filled, maxCopy);
                    filled += maxCopy;
                }
            }
        }

        // 論理 EOF（CurrentSize）で厳密にクランプする: EOF 以内の隙間はゼロ（sparse セマンティクス
        // — result はゼロ初期化済み）、EOF 以降は短縮する。persist は DeclaredSize でサーバー側も
        // 切り詰めるため、EOF 以降の旧サーバー内容が隙間読み取りで復活する非整合（round 5 H4）を防ぐ。
        // EOF 以内のダウンロード失敗は上で例外として伝播済みのため、ここでのゼロ埋めが
        // 「失敗を成功に変換する」ことはない（round 6: 握りつぶし削除）。
        long availFromOffset = ws.CurrentSize - offset;
        int eofLimit = availFromOffset <= 0 ? 0 : (int)Math.Min((long)buffer.Length, availFromOffset);
        filled = eofLimit;

        Array.Copy(result, 0, buffer, 0, filled);
        return filled;
    }

    private sealed record E2eeReadHandle(FileCache Snapshot) : IDisposable
    {
        public void Dispose() => Snapshot.Dispose();
    }

    private static bool IsReadGenerationChanged(Exception exception)
        => exception is E2eeReadIntegrityChangedException or V5ReadIntegrityChangedException or V7ReadIntegrityChangedException;

    private sealed record PlainReadHandle(string Path, Guid? EntryId, FileRangeVersion? Version);

    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        bytesRead = 0;

        // 書き込み中のハンドル（WriteState）からの読み込み: 書き込みバッファ + 既存をマージして返す。
        // エディタが読み書き両用で開いた際、編集前/編集中の内容を読めるようにする。
        if (info.Context is WriteState ws)
            return ReadFromWriteState(ws, buffer, out bytesRead, offset);

        // 非E2EE モード: Range リクエストで必要な部分のみダウンロード
        if (!_isE2ee)
        {
            if (info.Context is not PlainReadHandle { Version: not null } read)
                return DokanResult.InvalidParameter;
            if (buffer.Length == 0) return DokanResult.Success;

            try
            {
                // Task.Run で別スレッドで非同期実行し、結果を待機
                var data = Task.Run(async () =>
                {
                    return await CistaNasApiClientFiles.DownloadFileRangeAsync(
                        _api, _volumeName, read.Path, offset, buffer.Length, version: read.Version);
                }).GetAwaiter().GetResult();

                Array.Copy(data, 0, buffer, 0, data.Length);
                bytesRead = data.Length;
                return DokanResult.Success;
            }
            catch (IOException ex) when (ex.HResult == FileRangeVersion.ConflictHResult)
            {
                return DokanResult.SharingViolation;
            }
            catch
            {
                return DokanResult.InternalError;
            }
        }

        // E2EE モード: チャンクダウンロード + 復号化（ハッシュ検証付きキャッシュ）
        if (info.Context is not E2eeReadHandle readHandle)
            return DokanResult.InvalidParameter;
        string fileId = readHandle.Snapshot.FileId;

        try
        {
            // Task.Run で別スレッドで非同期実行し、結果を待機
            var result = Task.Run(async () =>
            {
                int localBytesRead = 0;
                var cache = readHandle.Snapshot;
                long contentGeneration = cache.ContentGeneration;

                // チャンク 0 から salt を抽出して fileKey を確定。
                // salt はファイル鍵の導出に使うため保持する。
                // v2 ファイル（KeyEpoch ≥ 1）は WrappedFileKey を GroupKey でアンラップした DEK を使う。
                cache.TryGetFileKey(out var fileKey, out var fileSalt);
                byte[]? fileKeyToUse = fileKey;
                try
                {
                    if (fileKey is null)
                    {
                        var (encData, rev0, chunkEpoch0) = await _api.DownloadChunkAsync(_volumeName, fileId, 0,
                            contentGeneration: contentGeneration);
                        if (encData.Length <= 16)
                            return (DokanResult.InternalError, 0);

                        fileSalt = new byte[16];
                        Buffer.BlockCopy(encData, 0, fileSalt, 0, 16);
                        byte[] derivedKey = cache.KeyEpoch >= 1
                            ? UnwrapFileKeyV2(cache)
                            : E2eeCrypto.DeriveFileKey(_masterKey!.Buffer, fileSalt);
                        fileKeyToUse = derivedKey;
                        int keyEpoch = cache.KeyEpoch;

                        // チャンク 0 を復号してキャッシュ
                        var chunk = keyEpoch >= 1
                            ? E2eeV2.DecryptChunk(encData, derivedKey,
                                new E2eeChunkContext(_v2!.VolumeIdString, fileId, 0, rev0,
                                    chunkEpoch0 > 0 ? chunkEpoch0 : keyEpoch), fileSalt, useChaCha20: UseChaCha20)
                            : E2eeCrypto.DecryptChunk(encData, derivedKey, 0, fileSalt, rev0, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                        try { PutChunkToPool(fileId, 0, chunk, ComputeHashHex(encData)); }
                        finally { CryptographicOperations.ZeroMemory(chunk); }

                        cache.SetFileKey(derivedKey, fileSalt);
                        fileKey = derivedKey;
                    }
                    int readFileKeyEpoch = cache.KeyEpoch;
                    string? readFileVolumeId = readFileKeyEpoch >= 1 ? _v2!.VolumeIdString : null;

                    // 他クライアント上書き検出のため、チャンク0のハッシュ検証を最初に行う
                    // salt が変わった場合は fileKey を再導出する必要がある
                    fileKeyToUse = fileKey;
                    var chunk0Cached = TryGetChunkFromPool(fileId, 0);
                    if (chunk0Cached.HasValue)
                    {
                        string? serverHash = null;
                        try
                        {
                            var (h0c, _) = await _api.GetChunkHashAsync(_volumeName, fileId, 0,
                                contentGeneration: contentGeneration);
                            serverHash = h0c;
                        }
                        catch { /* 通信失敗時は後で再ダウンロード */ }

                        if (serverHash is null || serverHash != chunk0Cached.Value.EncryptedHash)
                        {
                            // チャンク0が変わっている可能性があるため、再ダウンロードして salt を確認
                            var (chunk0Data, chunk0Rev, chunk0Epoch) = await _api.DownloadChunkAsync(_volumeName, fileId, 0,
                                contentGeneration: contentGeneration);
                            if (chunk0Data.Length > E2eeCrypto.SaltSize)
                            {
                                byte[] newSalt = new byte[E2eeCrypto.SaltSize];
                                Buffer.BlockCopy(chunk0Data, 0, newSalt, 0, E2eeCrypto.SaltSize);
                                if (readFileKeyEpoch >= 1)
                                {
                                    // v2: DEK は WrappedFileKey 由来で不変。salt 変化のみ反映して再復号する
                                    if (fileSalt is not null) CryptographicOperations.ZeroMemory(fileSalt);
                                    fileSalt = newSalt;
                                    cache.SetFileKey(fileKeyToUse!, newSalt);
                                    RemoveFileChunksFromPool(fileId);

                                    var chunk0 = E2eeV2.DecryptChunk(chunk0Data, fileKeyToUse!,
                                        new E2eeChunkContext(readFileVolumeId!, fileId, 0, chunk0Rev,
                                            chunk0Epoch > 0 ? chunk0Epoch : readFileKeyEpoch), newSalt);
                                    try { PutChunkToPool(fileId, 0, chunk0, ComputeHashHex(chunk0Data)); }
                                    finally { CryptographicOperations.ZeroMemory(chunk0); }
                                }
                                else
                                {
                                    var newKey = E2eeCrypto.DeriveFileKey(_masterKey!.Buffer, newSalt);

                                    // fileKey が変わった場合はキャッシュをクリアして再構築
                                    if (!CryptographicOperations.FixedTimeEquals(newKey, fileKey))
                                    {
                                        cache.SetFileKey(newKey, newSalt);
                                        if (fileKeyToUse is not null) CryptographicOperations.ZeroMemory(fileKeyToUse);
                                        if (fileSalt is not null) CryptographicOperations.ZeroMemory(fileSalt);
                                        fileKeyToUse = newKey;
                                        fileSalt = newSalt;
                                        RemoveFileChunksFromPool(fileId);

                                        // チャンク0を復号してキャッシュ
                                        var chunk0 = E2eeCrypto.DecryptChunk(chunk0Data, newKey, 0, newSalt, chunk0Rev, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                                        try { PutChunkToPool(fileId, 0, chunk0, ComputeHashHex(chunk0Data)); }
                                        finally { CryptographicOperations.ZeroMemory(chunk0); }
                                    }
                                    else CryptographicOperations.ZeroMemory(newKey);
                                }
                            }
                        }
                    }

                    // シーク最適化: offset から開始チャンクを計算
                    int startChunk = cache.ChunkCount > 0
                        ? Math.Min((int)(offset / _chunkSize), cache.ChunkCount - 1)
                        : 0;
                    long fileOffset = (long)startChunk * _chunkSize;

                    for (int i = startChunk; i < cache.ChunkCount && localBytesRead < buffer.Length; i++)
                    {
                        if (offset + localBytesRead >= cache.PlainLength)
                            break;

                        byte[]? chunk = null;
                        bool clearChunk = false;
                        try
                        {
                            // キャッシュヒット: ハッシュ検証で鮮度確認
                            var cached = TryGetChunkFromPool(fileId, i);
                            if (cached.HasValue)
                            {
                                string? serverHash = null;
                                try
                                {
                                    var (hi, _) = await _api.GetChunkHashAsync(_volumeName, fileId, i,
                                        contentGeneration: contentGeneration);
                                    serverHash = hi;
                                }
                                catch (Exception exception) when (!IsReadGenerationChanged(exception))
                                {
                                    // ハッシュ検証の通信失敗時はキャッシュを信頼せず再ダウンロード
                                }

                                if (serverHash is not null && serverHash == cached.Value.EncryptedHash)
                                {
                                    // ハッシュ一致 → クローンを利用
                                    chunk = cached.Value.Data;
                                    clearChunk = true;
                                }
                                else
                                {
                                    CryptographicOperations.ZeroMemory(cached.Value.Data);
                                    // ハッシュ不一致 or ハッシュなし or 通信失敗 → 再ダウンロード
                                    var (encData, rev, chunkEpoch) = await _api.DownloadChunkAsync(_volumeName, fileId, i,
                                        contentGeneration: contentGeneration);
                                    chunk = readFileKeyEpoch >= 1
                                        ? E2eeV2.DecryptChunk(encData, fileKeyToUse!,
                                            new E2eeChunkContext(readFileVolumeId!, fileId, i, rev,
                                                chunkEpoch > 0 ? chunkEpoch : readFileKeyEpoch), fileSalt!, useChaCha20: UseChaCha20)
                                        : E2eeCrypto.DecryptChunk(encData, fileKeyToUse!, i, fileSalt!, rev, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                                    clearChunk = true;
                                    PutChunkToPool(fileId, i, chunk, ComputeHashHex(encData));
                                }
                            }
                            else
                            {
                                // キャッシュミス: ダウンロード + 復号 + キャッシュ保存
                                var (encData, rev, chunkEpoch) = await _api.DownloadChunkAsync(_volumeName, fileId, i,
                                    contentGeneration: contentGeneration);
                                chunk = readFileKeyEpoch >= 1
                                    ? E2eeV2.DecryptChunk(encData, fileKeyToUse!,
                                        new E2eeChunkContext(readFileVolumeId!, fileId, i, rev,
                                            chunkEpoch > 0 ? chunkEpoch : readFileKeyEpoch), fileSalt!, useChaCha20: UseChaCha20)
                                    : E2eeCrypto.DecryptChunk(encData, fileKeyToUse!, i, fileSalt!, rev, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                                clearChunk = true;
                                PutChunkToPool(fileId, i, chunk, ComputeHashHex(encData));
                            }

                            long chunkStart = fileOffset;
                            long chunkEnd = chunkStart + chunk.Length;

                            if (offset < chunkEnd)
                            {
                                int copyOffset = (int)Math.Max(0, offset - chunkStart);
                                int maxCopy = Math.Min(chunk.Length - copyOffset, buffer.Length - localBytesRead);
                                if (offset + localBytesRead + maxCopy > cache.PlainLength)
                                    maxCopy = (int)Math.Max(0, cache.PlainLength - offset - localBytesRead);
                                if (maxCopy > 0)
                                {
                                    Buffer.BlockCopy(chunk, copyOffset, buffer, localBytesRead, maxCopy);
                                    localBytesRead += maxCopy;
                                }
                            }

                            fileOffset += chunk.Length;
                        }
                        finally
                        {
                            if (clearChunk && chunk is not null)
                                CryptographicOperations.ZeroMemory(chunk);
                        }
                    }

                    return (DokanResult.Success, localBytesRead);
                }
                finally
                {
                    if (fileKeyToUse is not null) CryptographicOperations.ZeroMemory(fileKeyToUse);
                    if (fileSalt is not null) CryptographicOperations.ZeroMemory(fileSalt);
                }
            }).GetAwaiter().GetResult();

            bytesRead = result.Item2;
            return result.Item1;
        }
        catch (Exception exception) when (IsReadGenerationChanged(exception))
        {
            RemoveFileChunksFromPool(fileId);
            if (_cache.TryRemove(fileId, out var stale)) stale.Dispose();
            InvalidateListingCaches();
            Array.Clear(buffer);
            bytesRead = 0;
            return DokanResult.Unsuccessful;
        }
        catch
        {
            bytesRead = 0;
            return DokanResult.InternalError;
        }
    }

    public NtStatus WriteFile(string fileName, byte[] buffer, out int bytesWritten, long offset, IDokanFileInfo info)
    {
        bytesWritten = 0;

        if (info.Context is WriteState ws)
        {
            try
            {
                // バッファへのマージはゲートで直列化する（別スレッドからの
                // Flush/Cleanup のスナップショット・読み取りと競合するため）。
                ws.Gate.Wait();
                try
                {
                    ws.Write(buffer, 0, buffer.Length, offset);
                }
                finally
                {
                    ws.Gate.Release();
                }
                // 既存E2EEファイルはdirtyチャンクだけを同期保存してから
                // Windowsへ書き込み成功を返す。Cleanupまで遅延させると、
                // OSキャッシュがサーバー未反映の内容を保持するため。
                // アップロードはバッファゲートを保持しない（UploadWriteState 参照）ため、
                // アップロード中も同一ハンドルの ReadFile / SetEndOfFile / 追加 Write は
                // 長時間ブロックされず、Dokan の IRP タイムアウトを回避できる。
                if (ws.ExistingFileId is not null)
                    UploadWriteState(ws);
                bytesWritten = buffer.Length;
                return DokanResult.Success;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.PreconditionFailed)
            {
                return DokanResult.SharingViolation;
            }
            catch
            {
                return DokanResult.InternalError;
            }
        }

        // 読み取り専用ハンドルへの書き込み
        return DokanResult.AccessDenied;
    }

    public NtStatus FlushFileBuffers(string fileName, IDokanFileInfo info)
    {
        // Flush must persist new files too: returning success before Cleanup
        // falsely acknowledges durability while all contents remain in RAM.
        if (info.Context is not WriteState ws)
            return DokanResult.Success;

        try
        {
            // HasPending == false でも UploadWriteState を経由する。進行中の persist が
            // スナップショット済み（HasPending == false）の間に flush が早期 return すると、
            // その persist が失敗しても Windows には「永続化成功」と報告されたままになる。
            // persist ゲートの取得を待つことで、進行中 persist の成否をこの IRP の結果に反映する
            // （失敗時は UploadWriteState 内でロールバックされ、この呼び出しが再試行する）。
            UploadWriteState(ws);
            return DokanResult.Success;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.PreconditionFailed)
        {
            return DokanResult.SharingViolation;
        }
        catch
        {
            return DokanResult.InternalError;
        }
    }


    internal static FileMetadata? FindOrdinaryAttributeEntry(
        IReadOnlyList<FileMetadata> entries, string path, out bool ambiguous)
    {
        FileMetadata? folded = null;
        ambiguous = false;
        foreach (var entry in entries)
        {
            if (string.Equals(entry.Name, path, StringComparison.Ordinal))
            {
                ambiguous = false;
                return entry;
            }

            if (!string.Equals(entry.Name, path, StringComparison.OrdinalIgnoreCase)) continue;
            if (folded is null) folded = entry;
            else ambiguous = true;
        }

        return ambiguous ? null : folded;
    }

    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        fileInfo = new FileInformation
        {
            FileName = fileName.TrimStart('\\'),
            Attributes = fileName == "\\" ? FileAttributes.Directory : FileAttributes.Normal,
            Length = 0,
        };

        if (fileName == "\\") return DokanResult.Success;

        // 書き込み中のファイル
        if (info.Context is WriteState ws)
        {
            fileInfo.FileName = ws.PlainName;
            fileInfo.Length = ws.CurrentSize;
            return DokanResult.Success;
        }

        // 非E2EE モード: ファイルパスから取得
        if (!_isE2ee)
        {
            var opened = info.Context as PlainReadHandle;
            var filePath = OrdinaryPath(opened?.Path ?? fileName);
            try
            {
                // For an identified handle, reuse attributes only for the
                // same entry. Do not cache a miss or use this for changes.
                Guid? openedEntryId = opened?.EntryId;
                if (!_ordinaryInfoCache.TryGet(filePath, out var entry, out long generation, out long started)
                    || (openedEntryId is not null && entry?.EntryId != openedEntryId))
                {
                    var entries = CistaNasApiClientFiles.ListFilesAsync(_api, _volumeName).GetAwaiter().GetResult();
                    entry = FindOrdinaryAttributeEntry(entries, filePath, out bool ambiguous);
                    if (ambiguous) return DokanResult.FileExists;
                    if (entry is null && opened is null &&
                        entries.Any(e => e.Name.StartsWith(filePath.TrimEnd('/') + "/", StringComparison.Ordinal)))
                    {
                        fileInfo.FileName = filePath.TrimEnd('/').Split('/')[^1];
                        fileInfo.Attributes = FileAttributes.Directory;
                        return DokanResult.Success;
                    }
                    if (entry is not null && string.Equals(entry.Name, filePath, StringComparison.Ordinal)
                        && (openedEntryId is null || entry.EntryId == openedEntryId))
                        _ordinaryInfoCache.Publish(filePath, entry, generation, started);
                }
                if (entry is null) return DokanResult.FileNotFound;

                fileInfo.Length = entry.Length;
                fileInfo.FileName = entry.Name;
                fileInfo.CreationTime = entry.CreatedAt.DateTime;
                fileInfo.LastWriteTime = entry.ModifiedAt.DateTime;
            }
            catch { return DokanResult.InternalError; }
            return DokanResult.Success;
        }

        // E2EE モード: fileId から取得
        if (info.Context is E2eeReadHandle pinned)
        {
            fileInfo.Length = pinned.Snapshot.PlainLength;
            fileInfo.FileName = pinned.Snapshot.PlainName;
            return DokanResult.Success;
        }
        string? fileId;
        try
        {
            fileId = FindFileId(fileName.TrimStart('\\'));
        }
        catch
        {
            // 一覧取得失敗を「ファイル無し」に変換しない（フェイルクローズ）
            return DokanResult.InternalError;
        }
        if (fileId is null) return DokanResult.FileNotFound;

        var cache = GetOrCreateCache(fileId);
        if (cache is not null)
        {
            fileInfo.Length = cache.PlainLength;
            fileInfo.FileName = cache.PlainName;
        }

        return DokanResult.Success;
    }

    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info)
    {
        files = new List<FileInformation>();

        // キャッシュヒットチェック
        if (_listingCache.TryGet(out var cached))
        {
            if (!_isE2ee)
                return ProjectOrdinaryDirectory(fileName, cached, out files);
            foreach (var (_, _, fi) in cached)
                files.Add(fi);
            return DokanResult.Success;
        }

        try
        {
            // 非E2EE モード: 通常ファイル API を使用
            if (!_isE2ee)
            {
                var entries = CistaNasApiClientFiles.ListFilesAsync(_api, _volumeName).GetAwaiter().GetResult();
                var listingEntries = new List<(string FileId, string PlainName, FileInformation Info)>();

                foreach (var entry in entries)
                {
                    var fi = new FileInformation
                    {
                        FileName = entry.Name,
                        Attributes = FileAttributes.Normal,
                        Length = entry.Length,
                        CreationTime = entry.CreatedAt.DateTime,
                        LastWriteTime = entry.ModifiedAt.DateTime,
                    };

                    listingEntries.Add((entry.Name, entry.Name, fi));
                }
                _listingCache.Set(listingEntries);
                return ProjectOrdinaryDirectory(fileName, listingEntries, out files);
            }

            // E2EE モード: ファイル名復号化
            var e2eeEntries = _api.ListFilesAsync(_volumeName).GetAwaiter().GetResult();
            var e2eeListingEntries = new List<(string FileId, string PlainName, FileInformation Info)>();

            foreach (var entry in e2eeEntries)
            {
                // v2 は entry.KeyEpoch の GroupKey（他 epoch にフォールバック）、v1 は masterKey で復号
                string plainName = TryDecryptNameForEntry(entry) ?? $"<{entry.FileId[..8]}...>";

                long plainLength = Math.Max(0, entry.EncryptedLength - E2eeCrypto.SaltSize - (long)entry.ChunkCount * E2eeCrypto.ChunkOverhead);

                var fi = new FileInformation
                {
                    FileName = plainName,
                    Attributes = FileAttributes.Normal,
                    Length = plainLength,
                    CreationTime = entry.CreatedAt.DateTime,
                    LastWriteTime = entry.ModifiedAt.DateTime,
                };

                e2eeListingEntries.Add((entry.FileId, plainName, fi));
                files.Add(fi);

                // ファイルキャッシュはID単位で更新し、名前キャッシュは一覧確定後に置き換える。
                if (!_cache.ContainsKey(entry.FileId))
                {
                    _cache.TryAdd(entry.FileId, new FileCache
                    {
                        PlainName = plainName,
                        FileId = entry.FileId,
                        ChunkCount = entry.ChunkCount,
                        PlainLength = plainLength,
                        ContentGeneration = entry.ContentGeneration,
                        KeyEpoch = entry.KeyEpoch,
                        WrappedFileKey = entry.WrappedFileKey,
                    });
                }
                else if (_cache.TryGetValue(entry.FileId, out var cachedEntry))
                {
                    lock (cachedEntry)
                    {
                        // Concurrent listings must not roll the shared metadata backwards.
                        if (entry.ContentGeneration >= cachedEntry.ContentGeneration)
                        {
                            cachedEntry.ChunkCount = entry.ChunkCount;
                            cachedEntry.PlainLength = plainLength;
                            cachedEntry.ContentGeneration = entry.ContentGeneration;
                            cachedEntry.KeyEpoch = entry.KeyEpoch;
                            cachedEntry.WrappedFileKey = entry.WrappedFileKey;
                        }
                    }
                }
            }

            lock (_fileIdCacheSync)
            {
                _fileIdCache.Clear();
                foreach (var (fileId, plainName, _) in e2eeListingEntries)
                    _fileIdCache[plainName] = fileId;
            }
            _listingCache.Set(e2eeListingEntries);
            return DokanResult.Success;
        }
        catch
        {
            return DokanResult.InternalError;
        }
    }

    // The API lists canonical full paths; Win32 enumeration needs immediate
    // children only, using names relative to the directory being enumerated.
    private static NtStatus ProjectOrdinaryDirectory(string fileName,
        IEnumerable<(string FileId, string PlainName, FileInformation Info)> catalog,
        out IList<FileInformation> files)
    {
        string directory = OrdinaryPath(fileName).TrimEnd('/');
        string prefix = directory.Length == 0 ? string.Empty : directory + "/";
        var children = new Dictionary<string, FileInformation>(StringComparer.Ordinal);
        foreach (var (_, path, info) in catalog)
        {
            if (!path.StartsWith(prefix, StringComparison.Ordinal) || path.Length == prefix.Length)
                continue;
            string child = path[prefix.Length..];
            int separator = child.IndexOf('/');
            if (separator < 0)
            {
                var file = info;
                file.FileName = child;
                children[child] = file;
            }
            else if (separator > 0)
            {
                string name = child[..separator];
                children.TryAdd(name, new FileInformation
                {
                    FileName = name,
                    Attributes = FileAttributes.Directory,
                });
            }
        }
        files = children.Values.ToList();
        return directory.Length == 0 || children.Count != 0
            ? DokanResult.Success : DokanResult.PathNotFound;
    }

    public NtStatus FindFilesWithPattern(string fileName, string searchPattern,
        out IList<FileInformation> files, IDokanFileInfo info)
    {
        var status = FindFiles(fileName, out files, info);
        if (status != DokanResult.Success) return status;

        if (searchPattern != "*")
        {
            files = files.Where(f => IsMatch(f.FileName, searchPattern)).ToList();
        }
        return DokanResult.Success;
    }

    public NtStatus DeleteFile(string fileName, IDokanFileInfo info)
    {
        string plainName = fileName.TrimStart('\\');

        // 非E2EE モード: ファイルパスで削除
        if (!_isE2ee)
        {
            try { CistaNasApiClientFiles.DeleteFileAsync(_api, _volumeName, plainName).GetAwaiter().GetResult(); }
            catch (Exception) { return DokanResult.InternalError; }

            InvalidateListingCaches();
            lock (_statsLock) { _cachedStats = null; }
            return DokanResult.Success;
        }

        // E2EE モード: fileId で削除
        string? fileId;
        try
        {
            fileId = FindFileId(plainName);
        }
        catch
        {
            // 一覧取得失敗を「ファイル無し」に変換しない（フェイルクローズ）
            return DokanResult.InternalError;
        }
        if (fileId is null) return DokanResult.FileNotFound;

        string? deleteLease = null;
        try
        {
            deleteLease = _api.AcquireWriteLeaseAsync(_volumeName, fileId).GetAwaiter().GetResult();
            _api.DeleteFileAsync(_volumeName, fileId, deleteLease).GetAwaiter().GetResult();
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Locked)
        {
            // 他ハンドルが書き込みリース保持中 → Windows の共有違反として報告
            return DokanResult.SharingViolation;
        }
        catch (Exception) { return DokanResult.InternalError; }
        finally
        {
            if (deleteLease is not null)
            {
                try { _api.ReleaseWriteLeaseAsync(_volumeName, fileId, deleteLease).GetAwaiter().GetResult(); }
                catch { }
            }
        }

        // 全レベルのキャッシュを無効化
        _cache.TryRemove(fileId, out _);
        RemoveFileChunksFromPool(fileId);
        InvalidateListingCaches();
        lock (_statsLock) { _cachedStats = null; }

        return DokanResult.Success;
    }

    public NtStatus DeleteDirectory(string fileName, IDokanFileInfo info) => DokanResult.Success;

    public NtStatus MoveFile(string oldName, string newName, bool replace, IDokanFileInfo info)
    {
        if (_isE2ee || info.IsDirectory) return DokanResult.NotImplemented;

        try
        {
            var source = OrdinaryPath((info.Context as PlainReadHandle)?.Path
                ?? (info.Context as PlainRangeWriteState)?.PlainName ?? oldName);
            var destination = OrdinaryPath(newName);
            if (source.Length == 0 || destination.Length == 0) return DokanResult.AccessDenied;
            // ReplaceFileW on Windows can move the original to a generated
            // backup before moving the replacement into place. A filesystem
            // callback cannot group these independent requests. Reject that
            // first move rather than ever leaving the original path missing.
            if (IsWindowsReplaceBackup(source, destination))
                return DokanResult.NotImplemented;

            var owner = info.Context;
            if (!ReservePlainMove(source, destination, owner)) return DokanResult.SharingViolation;
            try
            {
                if (owner is not PlainRangeWriteState writer)
                    return MovePlainCore(source, destination, replace, info, (owner as PlainReadHandle)?.EntryId);

                // Publish any pending source data first, then block new
                // callbacks on this handle while moving and rebinding it.
                UploadWriteState(writer);
                writer.PersistGate.Wait();
                try
                {
                    writer.Gate.Wait();
                    try
                    {
                        if (writer.HasPending || writer.ReplacementConflicted) return DokanResult.SharingViolation;
                        return MovePlainCore(source, destination, replace, info, writer.EntryId);
                    }
                    finally { writer.Gate.Release(); }
                }
                finally { writer.PersistGate.Release(); }
            }
            finally { ReleasePlainMove(source, destination); }
        }
        catch (HttpRequestException ex)
        {
            return ex.StatusCode switch
            {
                HttpStatusCode.Conflict => DokanResult.FileExists,
                HttpStatusCode.PreconditionFailed or HttpStatusCode.Locked => DokanResult.SharingViolation,
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized => DokanResult.AccessDenied,
                HttpStatusCode.NotFound => DokanResult.FileNotFound,
                _ => DokanResult.InternalError,
            };
        }
        catch { return DokanResult.InternalError; }
    }

    internal static bool IsWindowsReplaceBackup(string source, string destination)
    {
        const string marker = "~RF";
        const string extension = ".TMP";
        int digits = destination.Length - source.Length - marker.Length - extension.Length;
        if (digits is < 1 or > 8
            || !destination.StartsWith(source + marker, StringComparison.OrdinalIgnoreCase)
            || !destination.EndsWith(extension, StringComparison.OrdinalIgnoreCase))
            return false;
        foreach (char digit in destination.AsSpan(source.Length + marker.Length, digits))
            if (!Uri.IsHexDigit(digit)) return false;
        return true;
    }

    private NtStatus MovePlainCore(string source, string destination, bool replace, IDokanFileInfo info, Guid? openedEntryId)
    {
        var entries = CistaNasApiClientFiles.ListFilesAsync(_api, _volumeName).GetAwaiter().GetResult();
        var from = entries.FirstOrDefault(e => string.Equals(e.Name, source, StringComparison.Ordinal))
            ?? entries.FirstOrDefault(e => string.Equals(e.Name, source, StringComparison.OrdinalIgnoreCase));
        if (from is null) return DokanResult.FileNotFound;
        if (from.EntryId is not Guid sourceId || sourceId == Guid.Empty) return DokanResult.NotImplemented;
        if (openedEntryId is Guid opened && opened != sourceId) return DokanResult.SharingViolation;
        var to = entries.FirstOrDefault(e => string.Equals(e.Name, destination, StringComparison.Ordinal))
            ?? entries.FirstOrDefault(e => e.EntryId != sourceId && string.Equals(e.Name, destination, StringComparison.OrdinalIgnoreCase));
        if (to is not null && to.EntryId != sourceId && !replace) return DokanResult.FileExists;
        if (to is not null && to.EntryId is null) return DokanResult.NotImplemented;

        var target = to?.Name ?? destination;
        CistaNasApiClientFiles.MoveOrdinaryFileAsync(_api, _volumeName, from.Name, target,
            replace, sourceId, to?.EntryId ?? Guid.Empty).GetAwaiter().GetResult();

        if (info.Context is PlainRangeWriteState writer)
        {
            writer.RebindAfterMove(target, sourceId);
            MovePlainShare(writer, writer, target);
        }
        else if (info.Context is PlainReadHandle read)
        {
            var moved = read with { Path = target, EntryId = sourceId };
            info.Context = moved;
            MovePlainShare(read, moved, target);
        }
        InvalidateListingCaches();
        lock (_statsLock) _cachedStats = null;
        return DokanResult.Success;
    }

    public NtStatus SetEndOfFile(string fileName, long length, IDokanFileInfo info)
    {
        if (info.Context is WriteState ws)
        {
            try
            {
                // Write/Flush/Cleanup の persist と直列化する。
                // ゲート外で SetDeclaredSize（未永続化マーク）を行うと、
                // スナップショット取得と競合して truncation が無音に欠落する。
                ws.Gate.Wait();
                try
                {
                    ws.SetDeclaredSize(length);
                }
                finally
                {
                    ws.Gate.Release();
                }
                return DokanResult.Success;
            }
            catch
            {
                return DokanResult.InternalError;
            }
        }
        return DokanResult.Success;
    }

    public NtStatus SetAllocationSize(string fileName, long length, IDokanFileInfo info)
        => DokanResult.Success;

    public NtStatus GetDiskFreeSpace(out long freeBytesAvailable, out long totalNumberOfBytes,
        out long totalNumberOfFreeBytes, IDokanFileInfo info)
    {
        var stats = GetOrRefreshStats();
        const long unlimited = 100L * 1024 * 1024 * 1024 * 1024; // 100 TB fallback
        long quota = stats.UserQuotaBytes > 0 ? stats.UserQuotaBytes : unlimited;
        long free = Math.Max(0, quota - stats.UserUsedBytes);
        freeBytesAvailable = free;
        totalNumberOfBytes = quota;
        totalNumberOfFreeBytes = free;
        return DokanResult.Success;
    }

    public NtStatus GetVolumeInformation(out string volumeName, out FileSystemFeatures features,
        out string fileSystemName, out uint maximumComponentLength, IDokanFileInfo info)
    {
        volumeName = _isE2ee ? "CistaNAS E2EE" : "CistaNAS";
        features = FileSystemFeatures.CasePreservedNames | FileSystemFeatures.SupportsRemoteStorage;
        fileSystemName = "CistaNAS";
        maximumComponentLength = 255;
        return DokanResult.Success;
    }

    public NtStatus GetFileSecurity(string fileName, out FileSystemSecurity? security,
        AccessControlSections sections, IDokanFileInfo info)
    {
        security = null;
        return DokanResult.AccessDenied;
    }

    public NtStatus SetFileSecurity(string fileName, FileSystemSecurity security,
        AccessControlSections sections, IDokanFileInfo info)
        => DokanResult.AccessDenied;

    public NtStatus Mounted(string mountPoint, IDokanFileInfo info) => DokanResult.Success;
    public NtStatus Unmounted(IDokanFileInfo info) => DokanResult.Success;

    public NtStatus FindStreams(string fileName, out IList<FileInformation> streams, IDokanFileInfo info)
    {
        streams = [];
        return DokanResult.NotImplemented;
    }

    public NtStatus SetFileAttributes(string fileName, FileAttributes attributes, IDokanFileInfo info)
        => DokanResult.Success;

    public NtStatus SetFileTime(string fileName, DateTime? creationTime, DateTime? lastAccessTime,
        DateTime? lastWriteTime, IDokanFileInfo info)
        => DokanResult.Success;

    public NtStatus LockFile(string fileName, long offset, long length, IDokanFileInfo info)
        => DokanResult.Success;

    public NtStatus UnlockFile(string fileName, long offset, long length, IDokanFileInfo info)
        => DokanResult.Success;

    // ====================================================================
    // 内部ヘルパー
    // ====================================================================

    /// <summary>
    /// WriteState の未永続化データをサーバーへ persist する。
    /// 呼び出し規約: Gate 非保持で呼ぶこと。内部で (1) バッファゲートでスナップショットを取得して解放
    /// → (2) ネットワークアップロード（バッファゲート非保持）
    /// → (3) バッファゲートで後処理（解放 / 失敗ロールバック）、の順に進める。
    /// バッファゲートをネットワーク I/O 中に保持しないことで、同一ハンドルの ReadFile / WriteFile /
    /// SetEndOfFile がアップロード（低速回線では数秒〜10秒超）の間ブロックされて
    /// Dokan の IRP タイムアウト（MountService の options.TimeOut = 10s）で失敗しないようにする。
    /// persist ゲート（WriteState.PersistGate）は同一ハンドルの同時 persist
    /// （overlapped WriteFile の write-through と FlushFileBuffers / Cleanup の競合）を
    /// 直列化し、revision・リースの競合を防ぐ。ファイル単位のため、他ファイルの
    /// persist で阻塞されて無関係なハンドルが IRP タイムアウトになることはない。
    /// 例外はそのまま上位（Cleanup は void 制約でエラーを飲む）に伝播させる。
    /// </summary>
    internal void UploadWriteState(WriteState ws)
    {
        // 永続化済み判定（HasPending）は persist ゲート取得後に行う。ゲートの外で行うと、
        // 進行中の persist がスナップショット済み（HasPending == false）の間に
        // Cleanup が早期 return して Dispose（リース解放・バッファゼロ化）してしまう。
        ws.PersistGate.Wait();
        try
        {
            if (!ws.HasPending) return;

            switch (ws)
            {
                case PlainRangeWriteState plain:
                    UploadPlain(plain);
                    break;
                case E2eeChunkWriteState e2ee:
                    if (e2ee.ExistingFileId is null)
                        UploadE2eeNewFile(e2ee);
                    else
                        UploadE2eeDiff(e2ee);
                    break;
            }
        }
        finally
        {
            ws.PersistGate.Release();
        }

        InvalidateListingCaches();
        lock (_statsLock) { _cachedStats = null; }
    }

    private long? GetE2eeFinalizeExpectedRevision()
    {
        if (!_api.IsGroupTransportVolume(_volumeName)) return null;
        return _api.ListEntriesAsync(_volumeName).GetAwaiter().GetResult().Revision;
    }

    // 非E2EE: 汚れた範囲を PATCH（差分保存）。Critical-3 と同様、DELETE は呼ばない。
    // 切り詰め（SetEndOfFile での縮小）が入った場合は PATCH では長さを縮められないため、
    // サーバー内容 + ダーティレンジを合成した全体 PUT で確定する。
    private void UploadPlain(PlainRangeWriteState ws)
    {
        if (ws.ReplacementConflicted)
            throw new IOException("保存中に別の変更が確定しました。ファイルを開き直してください。");
        bool isNew = ws.ExistingFileId is null;
        Guid? expected = isNew ? Guid.Empty : ws.EntryId;
        List<(long Offset, byte[] Data)> taken;
        long serverLength;
        long snapshotSize;
        long preservedLength;
        ws.Gate.Wait();
        try
        {
            serverLength = ws.PersistedLength;
            snapshotSize = ws.CurrentSize;
            preservedLength = ws.PreservedLength;
            taken = ws.TakeRangesForUpload();
        }
        finally
        {
            ws.Gate.Release();
        }

        try
        {
            // A new or explicitly truncated file with no dirty ranges is entirely
            // zero-filled. Stream those zeros without allocating its logical size.
            if (taken.Count == 0 && (isNew || ws.TruncatedAtOpen))
            {
                using var zeros = new ZeroFilledReadStream(Math.Max(0, snapshotSize));
                ws.EntryId = CistaNasApiClientFiles.UploadFileAsync(_api, _volumeName, ws.PlainName, zeros, expected).GetAwaiter().GetResult().EntryId ?? ws.EntryId;
                CommitPlainLength(ws, snapshotSize, taken);
                return;
            }

            // CREATE_ALWAYS / TRUNCATE_EXISTING で開いたハンドル: 旧サーバー内容はすべて無効。
            // 現在の論理長（snapshotSize）をゼロ + ダーティレンジで全体 PUT する。PATCH を使うと
            // 書き込み位置以前の旧内容（切り詰め済みのはず）が残り、SetEndOfFile で拡張した場合も
            // 旧内容が復活するため、最初の保存は全体 PUT で確定する（round 6 H1）。
            if (ws.TruncatedAtOpen)
            {
                using var fullBuffer = new SecureBuffer(new byte[Math.Max(0, snapshotSize)]);
                byte[] full = fullBuffer.Buffer;
                foreach (var (off, data) in taken)
                {
                    if (off >= 0 && off + data.Length <= full.Length)
                        Buffer.BlockCopy(data, 0, full, (int)off, data.Length);
                }
                ws.EntryId = CistaNasApiClientFiles.UploadFileAsync(_api, _volumeName, ws.PlainName, full, expected).GetAwaiter().GetResult().EntryId ?? ws.EntryId;
                CommitPlainLength(ws, snapshotSize, taken);
                return;
            }

            long writtenEnd = taken.Count == 0 ? 0 : taken.Max(range => range.Offset + range.Data.Length);
            // New sparse/empty files and declared trailing zeros need a complete
            // upload. Ordinary writes retain PATCH to avoid a file-sized copy.
            if (isNew && (taken.Count == 0 || taken[0].Offset != 0 || snapshotSize > writtenEnd))
            {
                using var fullBuffer = new SecureBuffer(new byte[Math.Max(0, snapshotSize)]);
                byte[] full = fullBuffer.Buffer;
                foreach (var (off, data) in taken)
                {
                    if (off >= 0 && off + data.Length <= full.Length)
                        Buffer.BlockCopy(data, 0, full, (int)off, data.Length);
                }
                ws.EntryId = CistaNasApiClientFiles.UploadFileAsync(_api, _volumeName, ws.PlainName, full, expected).GetAwaiter().GetResult().EntryId ?? ws.EntryId;
                CommitPlainLength(ws, snapshotSize, taken);
                return;
            }

            if (taken.Count == 0 && snapshotSize == serverLength && preservedLength >= serverLength)
            {
                // 既存ファイルで書き込みなし・長さ変更なし → 何もしない。
                // 回帰: 「>= serverLength」で早期 return すると純粋な SetEndOfFile 拡張が
                // 消費済み pending ごと捨てられ、拡張が永続化されなかった。
                CommitPlainLength(ws, serverLength, taken);
                return;
            }

            if (preservedLength < serverLength || snapshotSize < serverLength || snapshotSize > Math.Max(serverLength, writtenEnd))
            {
                // 切り詰め、または書き込みなしの純粋な拡張: PATCH では長さを変更できないため、
                // サーバー内容 + ダーティ + 指定長で全体 PUT する。
                using var fullBuffer = new SecureBuffer(new byte[Math.Max(0, snapshotSize)]);
                byte[] full = fullBuffer.Buffer;
                FileRangeVersion? version = null;
                if (!isNew)
                {
                    // 切り詰め後も保持する先頭部分だけ Range 取得する。丸ごと DownloadFileAsync
                    // すると multi-GB ファイルの上書きで IRP 内に全体ダウンロードが発生し、
                    // メモリスパイク・タイムアウトの原因になっていた（round 6 H7）。
                    // 回帰: サーバー内容の取得に失敗して全ゼロで PUT すると既存内容を破壊するため、
                    // 例外は握りつぶさず persist 全体を失敗させロールバックする。
                    // 切り詰め宣言（DeclaredSize）以降・サーバー長以降はゼロで埋める。
                    long preserve = Math.Min(full.Length, preservedLength);
                    preserve = Math.Min(preserve, serverLength);
                    if (preserve > 0)
                    {
                        version = new FileRangeVersion();
                        byte[] existing = CistaNasApiClientFiles.DownloadFileRangeAsync(_api, _volumeName, ws.PlainName, 0,
                            (int)preserve, requireExactRange: true, version: version).GetAwaiter().GetResult();
                        try { Buffer.BlockCopy(existing, 0, full, 0, (int)preserve); }
                        finally { CryptographicOperations.ZeroMemory(existing); }
                    }
                }
                foreach (var (off, data) in taken)
                {
                    if (off < 0 || off >= full.Length) continue;
                    Buffer.BlockCopy(data, 0, full, (int)off, (int)Math.Min(data.Length, full.Length - off));
                }
                if (version is not null)
                    CistaNasApiClientFiles.ReplaceFileIfUnchangedAsync(_api, _volumeName, ws.PlainName, full, version, expectedEntryId: expected).GetAwaiter().GetResult();
                else
                    ws.EntryId = CistaNasApiClientFiles.UploadFileAsync(_api, _volumeName, ws.PlainName, full, expected).GetAwaiter().GetResult().EntryId ?? ws.EntryId;
                CommitPlainLength(ws, snapshotSize, taken);
                return;
            }

            // A flush is one publication. Separate PATCH calls could publish
            // the first range and fail on a later range.
            // An extending patch based on a stale EOF must not overwrite a concurrent append.
            long? guard = isNew ? null : serverLength;
            long? exactLength = !isNew && writtenEnd > serverLength ? serverLength : null;
            if (taken.Count > 1)
                ws.EntryId = CistaNasApiClientFiles.PatchFileBatchAsync(_api, _volumeName, ws.PlainName, taken, expectedEntryId: expected, minimumExistingLength: guard, expectedExistingLength: exactLength).GetAwaiter().GetResult() ?? ws.EntryId;
            else
            {
                var (off, data) = taken[0];
                ws.EntryId = CistaNasApiClientFiles.PatchFileRangeAsync(_api, _volumeName, ws.PlainName, off, data, expected, minimumExistingLength: guard, expectedExistingLength: exactLength).GetAwaiter().GetResult().EntryId ?? ws.EntryId;
            }
            CommitPlainLength(ws, Math.Max(serverLength, writtenEnd), taken);
        }
        catch (Exception ex)
        {
            if (ex is HttpRequestException { StatusCode: HttpStatusCode.PreconditionFailed })
                ws.ReplacementConflicted = true;
            // 失敗: 引き抜いたレンジを未永続化としてバッファへ戻す（Cleanup までに再試行される）
            ws.Gate.Wait();
            try { ws.RollbackRangeUpload(taken); }
            finally { ws.Gate.Release(); }
            throw;
        }
    }

    /// <summary>persist 成功後: 平文レンジを解放し、確認済みサーバー長を進める。</summary>
    private static void CommitPlainLength(PlainRangeWriteState ws, long persistedLength, List<(long Offset, byte[] Data)> taken)
    {
        ws.Gate.Wait();
        try
        {
            ws.CompleteRangeUpload(taken, persistedLength);
        }
        finally
        {
            ws.Gate.Release();
        }
    }

    // E2EE 新規ファイル: 新 fileSalt で全チャンク作成（従来方式、Critical-4 ロールバック維持）。
    // 共有 v2 状態がある場合は per-file DEK + GroupKey wrap（epoch は現行）で作成する。
    private void UploadE2eeNewFile(E2eeChunkWriteState ws)
    {
        bool isV2 = _v2 is not null;
        int keyEpoch = isV2 ? _v2!.CurrentEpoch : 0;
        if (isV2 && keyEpoch < 1)
            throw new InvalidOperationException("共有 v2 の GroupKey がありません（この共有から削除された可能性があります）。");
        byte[]? groupKey = isV2 ? _v2!.GetGroupKey(keyEpoch) : null;
        byte[]? dek = null;

        try
        {
            string encName = isV2
                ? E2eeCrypto.EncryptFilename(ws.PlainName, groupKey!)
                : E2eeCrypto.EncryptFilename(ws.PlainName, _masterKey!.Buffer);
            byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
            if (isV2)
                dek = E2eeV2.GenerateFileKey();
            else
                dek = E2eeCrypto.DeriveFileKey(_masterKey!.Buffer, fileSalt);
            byte[] fileKey = dek;

            // Gate 内で長さ確定 + スナップショット（ダーティチャンク引き抜き）。
            // PrepareForPersist が全チャンクを dict に揃えるため、スナップショットが
            // 0..chunkCount-1 をちょうど覆う。
            long plainLength;
            int chunkCount;
            long encLength;
            List<(int ChunkIndex, byte[] Original)> snapshot;
            ws.Gate.Wait();
            try
            {
                plainLength = ws.CurrentSize;
                chunkCount = E2eeCrypto.ComputeChunkCount(plainLength, _chunkSize);
                encLength = E2eeCrypto.ComputeEncryptedLength(plainLength, _chunkSize);
                ws.PrepareForPersist();
                snapshot = ws.TakeDirtyChunksForUpload(chunkCount);
            }
            finally
            {
                ws.Gate.Release();
            }

            // スナップショット（pending 取り込み）より後の失敗はすべて未永続化へ戻す必要がある。
            // 回帰: CreateFileAsync が try の外にあると、作成失敗時にロールバックされず
            // pending = 0 のまま例外が流れ、以降の再試行経路（Cleanup / 再 persist）が死ぬ。
            string? fileId = null;
            string? writeLease = null;
            WrappedAeadKey? localWrappedFileKey = null;
            bool finalized = false;
            long committedGeneration = 0;
            bool finalizeStarted = false;
            try
            {
                if (isV2)
                {
                    // v2: fileId を先に決定する（WrappedFileKey の AAD に fileId が bind されるため）
                    string preallocatedFileId = Guid.NewGuid().ToString("N");
                    var (wnonce, wct, wtag) = E2eeV2.WrapFileKey(fileKey, groupKey!, _v2!.VolumeIdString, preallocatedFileId, keyEpoch);
                    localWrappedFileKey = new WrappedAeadKey { Algorithm = "aes-256-gcm", Nonce = wnonce, Ciphertext = wct, Tag = wtag };
                    (fileId, writeLease) = _api.CreateFileAsync(
                        _volumeName, encName, encLength, chunkCount, keyEpoch,
                        new WrappedAeadKey { Algorithm = "aes-256-gcm", Nonce = wnonce, Ciphertext = wct, Tag = wtag },
                        preallocatedFileId).GetAwaiter().GetResult();
                }
                else
                {
                    (fileId, writeLease) = _api.CreateFileAsync(
                        _volumeName, encName, encLength, chunkCount).GetAwaiter().GetResult();
                }

                foreach (var (i, dirty) in snapshot)
                {
                    // 切り詰め領域（index ≥ 確定チャンク数）は送らない — snapshot には
                    // ロールバックに備えて含まれているが、この経路にはロールバック後も
                    // 切り詰めが確定する（finalize が chunkCount で確定する）ため破棄で正しい。
                    // スキップしないと chunkLen が負になり persist 全体が失敗する。
                    if (i >= chunkCount) continue;

                    int chunkLen = (int)Math.Min(_chunkSize, plainLength - (long)i * _chunkSize);
                    byte[] chunk = dirty.Length == chunkLen ? dirty : ResizeChunk(dirty, chunkLen);
                    byte[] encChunk = isV2
                        ? E2eeV2.EncryptChunk(chunk, fileKey,
                            new E2eeChunkContext(_v2!.VolumeIdString, fileId!, i, Revision: 0, keyEpoch),
                            isFirstChunk: i == 0, fileSalt, useChaCha20: UseChaCha20)
                        : E2eeCrypto.EncryptChunk(chunk, fileKey, i, fileSalt, isFirstChunk: i == 0, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                    try
                    {
                        _api.UploadChunkAsync(_volumeName, fileId!, i, encChunk, writeLease, keyEpoch: keyEpoch).GetAwaiter().GetResult();
                    }
                    finally { CryptographicOperations.ZeroMemory(encChunk); }
                }
                // FinalizeFile で長さ確定。新規ファイルでも切り詰め宣言（SetEndOfFile）が
                // ある場合は ChunkCount を渡してサーバー側も確実に論理切り詰めさせる。
                finalizeStarted = true;
                long? expectedRevision = GetE2eeFinalizeExpectedRevision();
                long? generation = _api.FinalizeNewFileAsync(_volumeName, fileId!, encLength, writeLease!, chunkCount,
                    expectedRevision).GetAwaiter().GetResult();
                committedGeneration = checked(expectedRevision + 1) ?? generation ?? 0;
                finalized = true;
            }
            catch
            {
                // 確定要求後は応答だけが失われた可能性があるため削除しない。
                // バッファ側は RollbackChunkUpload で未永続化に戻す（クローンがデータを保持）。
                try
                {
                    if (!finalizeStarted && fileId is not null && writeLease is not null)
                        _api.AbortUploadAsync(_volumeName, fileId, writeLease).GetAwaiter().GetResult();
                }
                catch { /* ベストエフォート */ }
                ws.Gate.Wait();
                try { ws.RollbackChunkUpload(snapshot); }
                finally { ws.Gate.Release(); }
                throw;
            }
            finally
            {
                if (writeLease is not null)
                {
                    try { _api.ReleaseWriteLeaseAsync(_volumeName, fileId!, writeLease).GetAwaiter().GetResult(); }
                    catch { }
                }
            }

            if (finalized)
            {
                lock (_fileIdCacheSync) _fileIdCache[ws.PlainName] = fileId!;
                _cache[fileId!] = new FileCache
                {
                    PlainName = ws.PlainName,
                    FileId = fileId!,
                    ChunkCount = chunkCount,
                    PlainLength = plainLength,
                    ContentGeneration = committedGeneration,
                    KeyEpoch = keyEpoch,
                    WrappedFileKey = localWrappedFileKey, // v2: 自分で wrap した DEK ラップ（差分保存時に再利用）
                };

                ws.Gate.Wait();
                try
                {
                    ws.CompleteChunkUpload(chunkCount, plainLength, snapshot);
                    // 回帰: CompleteChunkUpload がダーティチャンクを解放し既存状態を進めた後も
                    // ExistingFileId が null のままだと、同一ハンドルの次の persist が再び新規作成を
                    // 試みて（解放済みチャンクの全ゼロ再作成）承認済みデータを破壊する。
                    // 「既存ファイル」へ昇格し、次回から差分保存させる。fileKey は外側の finally で
                    // ゼロ化されるため昇格側で複製される。初期リースは上の finally で解放済みのため、
                    // 次回 persist の EnsureWriteLease で改めて取得する。
                    ws.PromoteToExisting(fileId!, dek!, fileSalt, keyEpoch, VolumeIdString, chunkCount, plainLength,
                        committedGeneration);
                }
                finally { ws.Gate.Release(); }
            }
        }
        finally
        {
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
        }
    }

    // E2EE 既存ファイル差分: 汚れたチャンクだけ再暗号化（revision+1）して差分上書き。fileSalt/fileKey は維持。
    private void UploadE2eeDiff(E2eeChunkWriteState ws)
    {
        string fileId = ws.ExistingFileId!;
        byte[] fileSalt = ws.ExistingFileSalt!;
        byte[] fileKey = ws.ExistingFileKey!;
        int keyEpoch = ws.ExistingFileKeyEpoch;
        string? volumeId = ws.ExistingVolumeId;

        // v2: handle-open と persist の間で rotation + rewrap が起きた可能性がある。
        // rewrap は DEK を不変のまま WrappedFileKey を張り替えるだけなので fileKey は有効だが、
        // チャンク AAD/nonce に刻む keyEpoch はアップロード時点のカタログ値（サーバー刻印と一致）に合わせる。
        if (volumeId is not null)
        {
            var entry = _api.ListFilesAsync(_volumeName).GetAwaiter().GetResult()
                .FirstOrDefault(f => string.Equals(f.FileId, fileId, StringComparison.Ordinal));
            if (entry is not null && entry.KeyEpoch >= 1)
                keyEpoch = entry.KeyEpoch;
        }

        // Gate 内で長さ確定 + PrepareForPersist + スナップショット（ダーティチャンク引き抜き）。
        // スナップショット済みのオリジナルを暗号化するため、ゲート解放後のアップロード中に
        // WriteFile が dict 内のクローンへ追記してもデータ破壊しない。
        long newPlainLength;
        int newChunkCount;
        List<(int ChunkIndex, byte[] Original)> snapshot;
        ws.Gate.Wait();
        try
        {
            ws.PrepareForPersist();
            newPlainLength = ws.CurrentSize;
            newChunkCount = E2eeCrypto.ComputeChunkCount(newPlainLength, _chunkSize);
            snapshot = ws.TakeDirtyChunksForUpload(newChunkCount);
        }
        finally
        {
            ws.Gate.Release();
        }

        try
        {
            // リースは persist 開始時に確保する。新規ファイル persist 成功後に昇格した状態は
            // 初期リース解放済みのため、ここで改めて取得される（PersistGate 内で直列化される）。
            string writeLease = ws.EnsureWriteLease();

            // 汚れたチャンクだけ再暗号化して replace（未変更チャンクは維持 → 末尾保持）。
            // スナップショットはチャンクインデックス順に送ること。サーバーは chunkIndex > ChunkCount を
            // 拒否するため、sparse 書き込み（例: 1 チャンクのファイルに index 2 へ書き込み →
            // index 1 がギャップ埋めで後から挿入される）で挿入順に送ると範囲外エラーになり、
            // persist 全体が失敗してバッファ済みデータが失われる。
            foreach (var (ci, chunk) in snapshot)
            {
                // 切り詰め領域（index ≥ 確定チャンク数）は送らない — finalize の ChunkCount 指定で
                // サーバー側も論理切り詰められる。スナップショットに含めているのは
                // ロールバック（切り詰め取り消し）に備えてデータを保持するため。
                if (ci >= newChunkCount) continue;

                int chunkLen = (int)Math.Min(_chunkSize, newPlainLength - (long)ci * _chunkSize);
                byte[] toEncrypt = chunk.Length == chunkLen ? chunk : ResizeChunk(chunk, chunkLen);

                // 現在 revision を取得し +1 で暗号化（暗号文世代を AAD に bind）。
                // 存在判定はサーバーの応答（404 → hash null）で行う。handle-open 時点の
                // ExistingChunkCount で判定すると、同一ハンドル内で作成・アップロードした
                // 追記チャンクの 2 回目以降の置換が rev 0 で暗号化され、サーバー記録の
                // revision と食い違って復号不能になる。
                var (currentHash, currentRev) = _api.GetChunkHashAsync(_volumeName, fileId, ci, writeLease,
                    ws.ExistingContentGeneration).GetAwaiter().GetResult();
                int nextRevision = currentHash is null ? 0 : currentRev + 1;

                byte[] encChunk = keyEpoch >= 1
                    ? E2eeV2.EncryptChunk(toEncrypt, fileKey,
                        new E2eeChunkContext(volumeId!, fileId, ci, nextRevision, keyEpoch),
                        isFirstChunk: ci == 0, fileSalt, useChaCha20: UseChaCha20)
                    : E2eeCrypto.EncryptChunk(toEncrypt, fileKey, ci, fileSalt,
                        isFirstChunk: ci == 0, revision: nextRevision, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
                try
                {
                    _api.UploadChunkAsync(_volumeName, fileId, ci, encChunk, writeLease, replace: true, keyEpoch: keyEpoch, revision: nextRevision).GetAwaiter().GetResult();

                    // チャンクプールのキャッシュを更新（新しい暗号文ハッシュで）
                    PutChunkToPool(fileId, ci, toEncrypt, ComputeHashHex(encChunk));
                }
                finally { CryptographicOperations.ZeroMemory(encChunk); }
            }

            // FinalizeFile で長さ確定（縮小時は ChunkCount 指定で論理切り詰め）
            int finalizeChunkCount = newChunkCount;
            long encLength = E2eeCrypto.ComputeEncryptedLength(newPlainLength, _chunkSize);
            long? expectedRevision = GetE2eeFinalizeExpectedRevision();
            long? generation = _api.FinalizeFileAsync(_volumeName, fileId, encLength, writeLease, finalizeChunkCount,
                expectedRevision).GetAwaiter().GetResult();
            long? committedGeneration = checked(expectedRevision + 1) ?? generation;

            // キャッシュ更新
            if (_cache.TryGetValue(fileId, out var cache))
            {
                cache.ChunkCount = finalizeChunkCount;
                cache.PlainLength = newPlainLength;
                if (committedGeneration.HasValue)
                    lock (cache) cache.ContentGeneration = committedGeneration.Value;
            }
            if (committedGeneration.HasValue)
                ws.SetContentGeneration(committedGeneration.Value);

            // 全チャンク + FinalizeFile が成功した時点でサーバーに永続化済み。
            // オリジナルを解放し、アップロード中に追い越しされていないクローンを除去して
            // 既存状態を確定したサーバー状態へ進める（追い越し書き込み分は未永続化として残る）。
            ws.Gate.Wait();
            try { ws.CompleteChunkUpload(finalizeChunkCount, newPlainLength, snapshot); }
            finally { ws.Gate.Release(); }
        }
        catch
        {
            // 失敗: オリジナルを解放し（dict のクローンがデータを保持）、未永続化に戻す
            ws.Gate.Wait();
            try { ws.RollbackChunkUpload(snapshot); }
            finally { ws.Gate.Release(); }
            throw;
        }
    }

    private static byte[] ResizeChunk(byte[] chunk, int newLen)
    {
        byte[] result = new byte[newLen];
        Array.Copy(chunk, result, Math.Min(chunk.Length, newLen));
        return result;
    }

    /// <summary>
    /// E2EE: 既存チャンクを DL + 復号して平文を返す（差分保存の RMW 用）。チャンクプールも更新。
    /// v2 ファイル（keyEpoch ≥ 1）はチャンク固有 epoch（ヘッダ欠如時は keyEpoch）で AAD / nonce を組む。
    /// </summary>
    internal byte[] LoadPlainChunkForWrite(string fileId, int chunkIndex, byte[] fileKey, byte[] fileSalt,
        int keyEpoch = 0, string? volumeId = null, long? contentGeneration = null)
    {
        var (data, revision, chunkEpoch) = _api.DownloadChunkAsync(_volumeName, fileId, chunkIndex,
            contentGeneration: contentGeneration).GetAwaiter().GetResult();
        try
        {
            byte[] chunk = keyEpoch >= 1
                ? E2eeV2.DecryptChunk(data, fileKey,
                    new E2eeChunkContext(volumeId!, fileId, chunkIndex, revision, chunkEpoch > 0 ? chunkEpoch : keyEpoch), fileSalt, useChaCha20: UseChaCha20)
                : E2eeCrypto.DecryptChunk(data, fileKey, chunkIndex, fileSalt, revision, algorithm: E2eeCrypto.ChunkAlgorithm(UseChaCha20));
            try
            {
                PutChunkToPool(fileId, chunkIndex, chunk, ComputeHashHex(data));
                return chunk;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(chunk);
                throw;
            }
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    // ---- チャンクプール操作（グローバル20チャンク上限、ハッシュ検証付き） ----

    /// <summary>チャンクをグローバルプールから取得（LRU 昇格付き）。なければ null。</summary>
    internal (byte[] Data, string EncryptedHash)? TryGetChunkFromPool(string fileId, int chunkIndex)
    {
        lock (_chunkPoolLock)
        {
            var key = (fileId, chunkIndex);
            if (_chunkPool.TryGetValue(key, out var entry))
            {
                _chunkLru.Remove(key);
                _chunkLru.AddFirst(key);
                return ((byte[])entry.Data.Buffer.Clone(), entry.EncryptedHash);
            }
            return null;
        }
    }

    /// <summary>チャンクをグローバルプールに保存（LRU 退避付き）。</summary>
    internal void PutChunkToPool(string fileId, int chunkIndex, byte[] data, string encryptedHash)
    {
        lock (_chunkPoolLock)
        {
            var key = (fileId, chunkIndex);
            // プールと呼び出し側のWriteStateで所有権を共有しない。
            // Cleanup時の平文ゼロクリアでプールまで破壊されるのを防ぐ。
            var buf = new SecureBuffer((byte[])data.Clone());
            if (_chunkPool.ContainsKey(key))
            {
                _chunkLru.Remove(key);
                _chunkLru.AddFirst(key);
                _chunkPool[key].Data.Dispose(); // 古いチャンクを VirtualUnlock + ゼロクリア
                _chunkPool[key] = (buf, encryptedHash);
                return;
            }

            _chunkPool[key] = (buf, encryptedHash);
            _chunkLru.AddFirst(key);

            while (_chunkPool.Count > MaxGlobalChunks)
            {
                var evict = _chunkLru.Last!.Value;
                _chunkLru.RemoveLast();
                if (_chunkPool.TryGetValue(evict, out var evicted))
                    evicted.Data.Dispose(); // 平文チャンクを VirtualUnlock + ゼロクリア
                _chunkPool.Remove(evict);
            }
        }
    }

    /// <summary>指定ファイルのチャンクを全てプールから除去。</summary>
    internal void RemoveFileChunksFromPool(string fileId)
    {
        lock (_chunkPoolLock)
        {
            var toRemove = _chunkPool.Keys.Where(k => k.FileId == fileId).ToList();
            foreach (var k in toRemove)
            {
                if (_chunkPool.TryGetValue(k, out var entry))
                    entry.Data.Dispose(); // 平文チャンクを VirtualUnlock + ゼロクリア
                _chunkPool.Remove(k);
                _chunkLru.Remove(k);
            }
        }
    }

    private static string ComputeHashHex(byte[] data)
        => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));

    /// <summary>共有 v2 の volumeId（チャンク AAD bind 用）。v2 状態がなければ null。</summary>
    internal string? VolumeIdString => _v2?.VolumeIdString;

    /// <summary>
    /// crypto format v2: カタログの WrappedFileKey を GroupKey[KeyEpoch] でアンラップして per-file DEK を返す。
    /// </summary>
    internal byte[] UnwrapFileKeyV2(FileCache cache)
    {
        if (_v2 is null)
            throw new InvalidOperationException("共有 v2 の鍵状態がありません。");
        var wfk = cache.WrappedFileKey
            ?? throw new IOException($"v2 ファイル '{cache.FileId}' の WrappedFileKey がカタログにありません。");
        return E2eeV2.UnwrapFileKey(wfk.Nonce, wfk.Ciphertext, wfk.Tag,
            _v2.GetGroupKey(cache.KeyEpoch), _v2.VolumeIdString, cache.FileId, cache.KeyEpoch);
    }

    /// <summary>
    /// エントリの暗号化ファイル名を復号する。v2 は entry.KeyEpoch を優先し、
    /// rotation + rewrap では名前が再暗号化されないため保持する他の epoch にもフォールバックする。
    /// 復号できない場合は null（masterKey を持たない v2 メンバーが v1 ファイルに当たる等）。
    /// </summary>
    internal string? TryDecryptNameForEntry(E2eeFileEntry entry)
    {
        if (entry.KeyEpoch >= 1 && _v2 is not null)
        {
            if (_v2.HasEpoch(entry.KeyEpoch))
            {
                try { return E2eeCrypto.DecryptFilename(entry.EncryptedName, _v2.GetGroupKey(entry.KeyEpoch)); }
                catch (CryptographicException) { /* rotation 前の epoch で暗号化された可能性 → フォールバック */ }
            }
            for (int epoch = _v2.CurrentEpoch; epoch >= 1; epoch--)
            {
                if (epoch == entry.KeyEpoch || !_v2.HasEpoch(epoch)) continue;
                try { return E2eeCrypto.DecryptFilename(entry.EncryptedName, _v2.GetGroupKey(epoch)); }
                catch (CryptographicException) { /* 次の epoch を試す */ }
            }
            return null;
        }
        if (_masterKey is null) return null;
        try { return E2eeCrypto.DecryptFilename(entry.EncryptedName, _masterKey.Buffer); }
        catch (CryptographicException) { return null; }
    }

    /// <summary>
    /// E2EE: plainName に対応する fileId を検索する。見つからなければ null。
    /// 一覧取得の失敗（ネットワーク障害・5xx）は例外のまま伝播する — 失敗を null に変換すると
    /// CreateNew の二重作成・Truncate の偽 FileNotFound を引き起こす（round 6）。
    /// CreateFile 呼び出し元で InternalError へ変換される。
    /// </summary>
    private string? FindFileId(string plainName)
    {
        lock (_fileIdCacheSync)
        {
            if (_fileIdCache.TryGetValue(plainName, out var fileId))
                return fileId;
        }

        // キャッシュミス: 一覧を取得して名前インデックスを構築
        var entries = _api.ListFilesAsync(_volumeName).GetAwaiter().GetResult();
        var fresh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            // 復号できないエントリ（他ユーザーの鍵の v1 ファイル等）は名前索引から外れる
            string? decrypted = TryDecryptNameForEntry(entry);
            if (decrypted is not null)
                fresh[decrypted] = entry.FileId;
        }
        lock (_fileIdCacheSync)
        {
            _fileIdCache.Clear();
            foreach (var (name, id) in fresh)
                _fileIdCache[name] = id;
            return _fileIdCache.TryGetValue(plainName, out var found) ? found : null;
        }
    }

    /// <summary>アンマウント時: マスターキー（VirtualUnlock 含む）・GroupKey・ファイルキー・平文チャンクをゼロクリア。</summary>
    public void Dispose()
    {
        _masterKey?.Dispose();
        _v2?.Dispose();
        foreach (var cache in _cache.Values)
            cache.Dispose();
        _cache.Clear();

        // 平文チャンクプールもゼロクリア
        lock (_chunkPoolLock)
        {
            foreach (var (_, (data, _)) in _chunkPool)
                data.Dispose(); // SecureBuffer.Dispose（VirtualUnlock + ゼロクリア）
            _chunkPool.Clear();
            _chunkLru.Clear();
        }
    }

    private FileCache? GetOrCreateCache(string fileId)
    {
        // TryGetValue のみ使用 - 見つからなければ null を返す
        if (_cache.TryGetValue(fileId, out var c)) return c;

        // 見つからない場合のみ作成を試みる - API 失敗時は null を返す（キャッシュに保存しない）
        try
        {
            var entries = _api.ListFilesAsync(_volumeName).GetAwaiter().GetResult();
            var entry = entries.FirstOrDefault(e => e.FileId == fileId);
            if (entry is null) return null;

            // 名前が復号できない（他ユーザーの鍵の v1 ファイル等）場合はプレースホルダ表示
            string plainName = TryDecryptNameForEntry(entry) ?? $"<{fileId[..Math.Min(8, fileId.Length)]}...>";
            long plainLength = Math.Max(0, entry.EncryptedLength - E2eeCrypto.SaltSize - (long)entry.ChunkCount * E2eeCrypto.ChunkOverhead);
            var cache = new FileCache
            {
                PlainName = plainName,
                FileId = fileId,
                ChunkCount = entry.ChunkCount,
                PlainLength = plainLength,
                ContentGeneration = entry.ContentGeneration,
                KeyEpoch = entry.KeyEpoch,
                WrappedFileKey = entry.WrappedFileKey,
            };
            lock (_fileIdCacheSync) _fileIdCache[plainName] = fileId;
            _cache.TryAdd(fileId, cache);
            return cache;
        }
        catch
        {
            return null;
        }
    }

    private void InvalidateListingCaches()
    {
        _listingCache.Invalidate();
        _ordinaryInfoCache.Invalidate();
        if (!_isE2ee) return;
        lock (_fileIdCacheSync) _fileIdCache.Clear();
    }

    private static bool IsMatch(string name, string pattern)
    {
        if (pattern == "*") return true;
        try { return System.Text.RegularExpressions.Regex.IsMatch(name, WildcardToRegex(pattern)); }
        catch { return false; }
    }

    private (long UserUsedBytes, long UserQuotaBytes) GetOrRefreshStats()
    {
        lock (_statsLock)
        {
            if (_cachedStats is not null) return _cachedStats.Value;

            // 非E2EE モード: ディスク容量は無制限
            if (!_isE2ee)
            {
                const long unlimited = 100L * 1024 * 1024 * 1024 * 1024; // 100 TB
                _cachedStats = (0, unlimited);
                return _cachedStats.Value;
            }

            // E2EE モード: API から取得
            try
            {
                var stats = _api.GetVolumeStatsAsync(_volumeName).GetAwaiter().GetResult();
                var result = (stats.UserUsedBytes, stats.UserQuotaBytes);
                _cachedStats = result;
                return result;
            }
            catch
            {
                // API 取得失敗時は無制限を返す
                return (0, 0);
            }
        }
    }

    private static string WildcardToRegex(string pattern)
        => "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
}
