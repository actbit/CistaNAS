using System.Threading;
using Amazon.S3;
using Amazon.S3.Model;
using CistaNAS.Web.Configuration;
using System.Globalization;

namespace CistaNAS.Web.Storage;

/// <summary>
/// AWS S3 互換ストレージプロバイダ（RustFS / LocalStack 対応）。
/// メタデータを S3 バケットに保存し、volume.dat はローカルに保持。
/// </summary>
public sealed class S3StorageProvider : IStorageProvider, IAsyncDisposable
{
    private readonly IAmazonS3 _client;
    private readonly string _bucket;
    private readonly string _prefix;
    private readonly S3ConditionalRequestOptions _conditionalRequests;
    private readonly bool _hasCompatibleEndpoint;
    private volatile bool _canonicalAdmissionProved;
    private volatile bool _v8AdmissionProved;
    private volatile bool _compatibleV8ImmutableProved;
    private readonly bool _immutableCreateRequested;
    private readonly bool _nativeImmutableCreate;
    public string RecoveryIdentity { get; }
    public bool SupportsImmutableCreate => _nativeImmutableCreate || _compatibleV8ImmutableProved;
    private static readonly TimeSpan LockLease = TimeSpan.FromMinutes(5);

    public S3StorageProvider(string bucket, string region, string? endpointOverride, string? pathPrefix)
        : this(bucket, region, endpointOverride, pathPrefix, null, null) { }

    public S3StorageProvider(string bucket, string region, string? endpointOverride, string? pathPrefix,
        S3ConditionalRequestOptions? conditionalRequests)
        : this(bucket, region, endpointOverride, pathPrefix, null, conditionalRequests) { }

    internal S3StorageProvider(string bucket, string region, string? endpointOverride, string? pathPrefix,
        IAmazonS3? client)
        : this(bucket, region, endpointOverride, pathPrefix, client, null) { }

    public S3StorageProvider(string bucket, string region, string? endpointOverride, string? pathPrefix,
        S3ConditionalRequestOptions? conditionalRequests, bool enableImmutableCreate)
        : this(bucket, region, endpointOverride, pathPrefix, null, conditionalRequests, enableImmutableCreate) { }

    internal S3StorageProvider(string bucket, string region, string? endpointOverride, string? pathPrefix,
        IAmazonS3? client, S3ConditionalRequestOptions? conditionalRequests, bool enableImmutableCreate = false,
        bool isolatedImmutableFixture = false)
    {
        _bucket = bucket;
        _prefix = NormalizePrefix(pathPrefix);
        _conditionalRequests = conditionalRequests ?? new S3ConditionalRequestOptions();
        _hasCompatibleEndpoint = !string.IsNullOrEmpty(endpointOverride);

        var config = new AmazonS3Config
        {
            RegionEndpoint = string.IsNullOrEmpty(region)
                ? Amazon.RegionEndpoint.USEast1
                : Amazon.RegionEndpoint.GetBySystemName(region),
            ForcePathStyle = !string.IsNullOrEmpty(endpointOverride),
        };
        if (!string.IsNullOrEmpty(endpointOverride))
            config.ServiceURL = endpointOverride;
        // A compatible endpoint may ignore conditional headers. Require the SDK's
        // existing config to ignore URL overrides (e.g. AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true),
        // rather than rewriting the configuration of existing storage operations.
        _immutableCreateRequested = enableImmutableCreate;
        _nativeImmutableCreate = enableImmutableCreate && _conditionalRequests.PutIfNoneMatch
            && ((string.IsNullOrEmpty(endpointOverride) && client is null && config.IgnoreConfiguredEndpointUrls)
                || isolatedImmutableFixture);

        string destination = string.IsNullOrEmpty(endpointOverride)
            ? "aws:" + config.RegionEndpoint.SystemName
            : new Uri(endpointOverride).GetComponents(UriComponents.SchemeAndServer | UriComponents.Path,
                UriFormat.UriEscaped).TrimEnd('/');
        RecoveryIdentity = System.Text.Json.JsonSerializer.Serialize(new[] { "s3", destination, _bucket, _prefix });

        _client = client ?? new AmazonS3Client(config);
    }

    private string FullPath(string blobPath) => _prefix + blobPath;

    private static string NormalizePrefix(string? prefix)
        => string.IsNullOrEmpty(prefix) ? "" : prefix.TrimEnd('/') + "/";

    public async Task<byte[]?> ReadAsync(string blobPath, CancellationToken ct = default)
    {
        try
        {
            using var response = await _client.GetObjectAsync(_bucket, FullPath(blobPath), ct);
            using var ms = new MemoryStream();
            await response.ResponseStream.CopyToAsync(ms, ct);
            return ms.ToArray();
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    public async Task<bool> CopyToAsync(string blobPath, Stream destination, CancellationToken ct = default)
    {
        try
        {
            using var response = await _client.GetObjectAsync(_bucket, FullPath(blobPath), ct);
            await response.ResponseStream.CopyToAsync(destination, ct);
            return true;
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    public async Task<bool> TryCreateImmutableAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        if (!SupportsImmutableCreate) throw new NotSupportedException("Immutable S3 object creation is not enabled.");
        ArgumentException.ThrowIfNullOrEmpty(blobPath);
        ArgumentNullException.ThrowIfNull(content);
        if (!content.CanSeek || content.Position != 0)
            throw new ArgumentException("Immutable S3 PUT requires a seekable stream positioned at zero.", nameof(content));
        ct.ThrowIfCancellationRequested();

        try
        {
            // Single PUT only; no TransferUtility multipart path or unconditional retry.
            var response = await _client.PutObjectAsync(new PutObjectRequest
            {
                BucketName = _bucket,
                Key = FullPath(blobPath),
                InputStream = content,
                IfNoneMatch = "*",
                AutoCloseStream = false,
                AutoResetStreamPosition = true,
            }, ct);
            if (response.HttpStatusCode != System.Net.HttpStatusCode.OK)
                throw new IOException("Immutable S3 PUT returned an unexpected response.");
            return true;
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.PreconditionFailed)
        {
            return false;
        }
        // A 409 or lost acknowledgement is not proof either way. Caller must reconcile
        // the existing object with its own expected digest before advancing metadata.
    }

    // Use only the existing qualified immutable-provider gate, plus the
    // explicitly supported conditional replacement capability. Compatible
    // endpoints do not gain production eligibility from this fixture.
    internal bool SupportsCanonicalAdmission => (_nativeImmutableCreate || _canonicalAdmissionProved)
        && _conditionalRequests.PutIfNoneMatch && _conditionalRequests.PutIfMatch;

    // Compatible endpoints have a separate explicit, per-instance bounded
    // admission qualification. This never changes the V8 immutable-object
    // capability, uses one fixed generated probe rather than user data,
    // and refuses any ambiguous or ignored conditional response.
    internal async Task QualifyCompatibleCanonicalAdmissionAsync(CancellationToken ct)
    {
        if (SupportsCanonicalAdmission) return;
        if (!_hasCompatibleEndpoint || !_conditionalRequests.PutIfNoneMatch || !_conditionalRequests.PutIfMatch)
            throw new NotSupportedException("Compatible canonical admission requires explicit conditional create and replace support.");
        await QualifyAdmissionProbeAsync(FullPath(".canonical-server-admission.probe"), "CSP1", ct);
        _canonicalAdmissionProved = true;
    }

    // Separate qualification and marker namespace. The V8 authority must
    // not inherit permission from a canonical/legacy probe. In particular,
    // the probe does not turn on immutable writes for an ordinary provider.
    internal bool SupportsV8WriterAdmission => SupportsImmutableCreate
        && _conditionalRequests.PutIfNoneMatch && _conditionalRequests.PutIfMatch
        && (!_hasCompatibleEndpoint || _v8AdmissionProved);

    internal async Task QualifyV8WriterAdmissionAsync(CancellationToken ct)
    {
        if (SupportsV8WriterAdmission) return;
        if (!SupportsImmutableCreate || !_hasCompatibleEndpoint
            || !_conditionalRequests.PutIfNoneMatch || !_conditionalRequests.PutIfMatch)
            throw new NotSupportedException("V8 admission requires qualified immutable creation and conditional replacement.");
        await QualifyAdmissionProbeAsync(FullPath(".v8-writer-admission.probe"), "V8P1", ct);
        _v8AdmissionProved = true;
    }

    // Only an explicit, stopped V8 writer qualification path may call this.
    // Constructor opt-in alone, canonical qualification, or an ordinary instance
    // never grants compatible immutable writes. The same conditional PUT path
    // is proved in the exact bucket/prefix; the result is per instance.
    internal async Task QualifyCompatibleV8ImmutableWriterAsync(bool operatorOptIn, CancellationToken ct)
    {
        if (!operatorOptIn || !_hasCompatibleEndpoint || !_immutableCreateRequested
            || !_conditionalRequests.PutIfNoneMatch || !_conditionalRequests.PutIfMatch)
            throw new NotSupportedException("Explicit compatible V8 immutable writer qualification is required.");
        if (_compatibleV8ImmutableProved && SupportsV8WriterAdmission) return;
        await QualifyAdmissionProbeAsync(FullPath(".v8-writer-admission.probe"), "V8P1", ct);
        // Publish eligibility only after both no-replace and exact ETag CAS
        // have completed and the probe has been read back. No generic fallback.
        _v8AdmissionProved = true;
        _compatibleV8ImmutableProved = true;
    }

    private async Task QualifyAdmissionProbeAsync(string key, string domain, CancellationToken ct)
    {
        var initial = await ReadAdmissionObjectAsync(key, ct);
        byte[] a = NewProbe(domain), b = NewProbe(domain);
        var creates = await Task.WhenAll(PutAdmissionObjectAsync(key, null, a, ct),
            PutAdmissionObjectAsync(key, null, b, ct));
        var current = await ReadAdmissionObjectAsync(key, ct)
            ?? throw new InvalidDataException("Compatible canonical admission probe disappeared.");
        if (!IsProbe(current.Body, domain) || (initial is null
            ? creates.Count(x => x) != 1 || !current.Body.AsSpan().SequenceEqual(creates[0] ? a : b)
            : creates.Any(x => x) || !IsProbe(initial.Body, domain) || initial.ETag != current.ETag
                || !initial.Body.AsSpan().SequenceEqual(current.Body)))
            throw new InvalidDataException("Compatible endpoint failed the canonical conditional-create probe.");
        byte[] c = NewProbe(domain), d = NewProbe(domain);
        var exchanges = await Task.WhenAll(PutAdmissionObjectAsync(key, current.ETag, c, ct),
            PutAdmissionObjectAsync(key, current.ETag, d, ct));
        var exchanged = await ReadAdmissionObjectAsync(key, ct)
            ?? throw new InvalidDataException("Compatible canonical admission probe disappeared.");
        if (exchanges.Count(x => x) != 1 || exchanged.ETag == current.ETag
            || !exchanged.Body.AsSpan().SequenceEqual(exchanges[0] ? c : d)
            || await PutAdmissionObjectAsync(key, current.ETag, NewProbe(domain), ct))
            throw new InvalidDataException("Compatible endpoint failed the canonical conditional-replace probe.");
        var final = await ReadAdmissionObjectAsync(key, ct);
        if (final is null || final.ETag != exchanged.ETag || !final.Body.AsSpan().SequenceEqual(exchanged.Body))
            throw new InvalidDataException("Compatible admission probe outcome changed.");
    }

    private static byte[] NewProbe(string domain)
    {
        byte[] result = new byte[20];
        System.Text.Encoding.ASCII.GetBytes(domain).CopyTo(result, 0);
        Guid.NewGuid().TryWriteBytes(result.AsSpan(4));
        return result;
    }
    private static bool IsProbe(byte[] body, string domain) => body.Length == 20
        && body.AsSpan(0, 4).SequenceEqual(System.Text.Encoding.ASCII.GetBytes(domain)) && new Guid(body.AsSpan(4)) != Guid.Empty;

    internal async Task<bool> CompareExchangeCanonicalAdmissionAsync(byte[]? expected,
        byte[] replacement, CancellationToken ct)
    {
        if (!SupportsCanonicalAdmission)
            throw new NotSupportedException("Conditional canonical storage admission is not qualified on this provider.");
        return await CompareExchangeAdmissionObjectAsync(FullPath(CanonicalStorageAdmission.Key), expected, replacement, ct);
    }

    internal async Task<bool> CompareExchangeV8WriterAdmissionAsync(byte[]? expected,
        byte[] replacement, CancellationToken ct)
    {
        if (!SupportsV8WriterAdmission)
            throw new NotSupportedException("Conditional V8 storage admission is not qualified on this provider.");
        return await CompareExchangeAdmissionObjectAsync(FullPath(V8WriterStorageAdmission.Key), expected, replacement, ct);
    }

    // A read is allowed even before qualification so an ordinary startup can
    // detect a pre-existing marker and fail closed without writing anything.
    internal async Task<byte[]?> ReadV8WriterAdmissionAsync(CancellationToken ct)
        => (await ReadAdmissionObjectAsync(FullPath(V8WriterStorageAdmission.Key), ct))?.Body;

    private async Task<bool> CompareExchangeAdmissionObjectAsync(string key, byte[]? expected, byte[] replacement, CancellationToken ct)
    {
        string? etag = null;
        if (expected is not null)
        {
            var current = await ReadAdmissionObjectAsync(key, ct);
            if (current is null || !current.Body.AsSpan().SequenceEqual(expected)) return false;
            etag = current.ETag;
        }
        return await PutAdmissionObjectAsync(key, etag, replacement, ct);
    }

    private sealed record AdmissionObject(byte[] Body, string ETag);
    private async Task<AdmissionObject?> ReadAdmissionObjectAsync(string key, CancellationToken ct)
    {
        try
        {
            using var response = await _client.GetObjectAsync(_bucket, key, ct);
            if (response.ContentLength is < 1 or > CanonicalStorageAdmission.MaxBytes
                || string.IsNullOrWhiteSpace(response.ETag))
                throw new InvalidDataException("Storage admission has an invalid length or ETag.");
            byte[] current = new byte[(int)response.ContentLength];
            await response.ResponseStream.ReadExactlyAsync(current, ct);
            if (response.ResponseStream.ReadByte() != -1)
                throw new InvalidDataException("Storage admission changed during read.");
            return new(current, response.ETag);
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        { return null; }
    }

    private async Task<bool> PutAdmissionObjectAsync(string key, string? etag, byte[] replacement, CancellationToken ct)
    {
        using var input = new MemoryStream(replacement, writable: false);
        try
        {
            var response = await _client.PutObjectAsync(new PutObjectRequest
            {
                BucketName = _bucket, Key = key, InputStream = input,
                IfNoneMatch = etag is null ? "*" : null, IfMatch = etag,
                AutoCloseStream = false, AutoResetStreamPosition = true
            }, ct);
            if (response.HttpStatusCode != System.Net.HttpStatusCode.OK)
                throw new IOException("Conditional storage admission gave an unknown response.");
            return true;
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.PreconditionFailed)
        { return false; }
        // Conflict or lost acknowledgement leaves outcome unknown, never
        // attempt an unconditional write, expiration or delete.
    }

    public async Task WriteAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        // 呼び出し側が正しい Position を設定済みの前提。
        // 上位の VolumeMetadataStore.SaveAsync は MemoryStream を渡すため不要だが、
        // 将来の呼び出し元での誤用を防ぐため検査を残す。
        if (content.CanSeek && content.Position != 0 && content.Length > 0)
            content.Position = 0;
        var request = new PutObjectRequest
        {
            BucketName = _bucket,
            Key = FullPath(blobPath),
            InputStream = content,
        };
        await _client.PutObjectAsync(request, ct);
    }

    public async Task WriteAtomicAsync(string blobPath, Stream content, CancellationToken ct = default)
    {
        // 単一の上書き PUT で原子的に置換。S3 の単一オブジェクト PUT は
        // read-after-write 強一貫性で原子的（旧値か新値かの二者択一、部分破損しない）。
        // tmp→copy→delete 連鎖と異なり故障点が1つで、孤立 tmp オブジェクトも発生しない。
        if (content.CanSeek && content.Position != 0)
            content.Position = 0;
        var request = new PutObjectRequest
        {
            BucketName = _bucket,
            Key = FullPath(blobPath),
            InputStream = content,
        };
        await _client.PutObjectAsync(request, ct);
    }

    public async Task DeleteAsync(string blobPath, CancellationToken ct = default)
    {
        try { await _client.DeleteObjectAsync(_bucket, FullPath(blobPath), ct); }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { }
    }

    public async Task<bool> ExistsAsync(string blobPath, CancellationToken ct = default)
    {
        try
        {
            await _client.GetObjectMetadataAsync(_bucket, FullPath(blobPath), ct);
            return true;
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    public async Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default)
    {
        var request = new ListObjectsV2Request
        {
            BucketName = _bucket,
            Prefix = string.IsNullOrEmpty(prefix) ? _prefix : FullPath(prefix),
        };

        var result = new List<string>();
        ListObjectsV2Response response;
        do
        {
            response = await _client.ListObjectsV2Async(request, ct);
            foreach (var obj in response.S3Objects ?? [])
            {
                string key = obj.Key;
                if (key.StartsWith(_prefix))
                    key = key[_prefix.Length..];
                result.Add(key);
            }
            request.ContinuationToken = response.NextContinuationToken;
        } while (response.IsTruncated == true);

        return result;
    }

    public async Task<IDisposable> AcquireLockAsync(string lockPath, CancellationToken ct = default)
    {
        var key = FullPath(".locks/" + lockPath);
        while (true)
        {
            try
            {
                var expiry = DateTimeOffset.UtcNow.Add(LockLease).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
                using var body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(expiry));
                var response = await _client.PutObjectAsync(new PutObjectRequest
                {
                    BucketName = _bucket,
                    Key = key,
                    InputStream = body,
                    IfNoneMatch = _conditionalRequests.PutIfNoneMatch ? "*" : null,
                }, ct);
                return new S3LockReleaser(_client, _bucket, key, response.ETag,
                    _conditionalRequests.PutIfMatch, _conditionalRequests.DeleteIfMatch);
            }
            catch (AmazonS3Exception ex) when (ex.StatusCode is System.Net.HttpStatusCode.PreconditionFailed or System.Net.HttpStatusCode.Conflict)
            {
                try
                {
                    var metadata = await _client.GetObjectMetadataAsync(_bucket, key, ct);
                    using var existing = await _client.GetObjectAsync(_bucket, key, ct);
                    using var reader = new StreamReader(existing.ResponseStream);
                    var text = await reader.ReadToEndAsync(ct);
                    if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var expiresAt) &&
                        expiresAt <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
                    {
                        var deleteRequest = new DeleteObjectRequest
                        {
                            BucketName = _bucket,
                            Key = key,
                            IfMatch = _conditionalRequests.DeleteIfMatch ? metadata.ETag : null,
                        };
                        await _client.DeleteObjectAsync(deleteRequest, ct);
                        continue;
                    }
                }
                catch (AmazonS3Exception staleRace) when (staleRace.StatusCode is System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.PreconditionFailed or System.Net.HttpStatusCode.Conflict)
                {
                    continue;
                }
                await Task.Delay(100, ct);
            }
        }
    }

    /// <summary>ロックを辞書から解除。保持中のセマフォ削除によるデッドロックを防ぐため no-op。</summary>
    public void RemoveLock(string lockPath)
    {
        // セマフォはプロセス存続期間中辞書に残る。
        // 保持中に TryRemove すると次の AcquireLockAsync が新しいセマフォを作成し、
        // 古い保持者の Release が新しいセマフォに伝わらずデッドロックするため削除しない。
    }

    public ValueTask DisposeAsync()
    {
        _client.Dispose();
        return default;
    }

    internal sealed class S3LockReleaser : IDisposable
    {
        private readonly IAmazonS3 _client;
        private readonly string _bucket;
        private readonly string _key;
        private readonly SemaphoreSlim _gate = new(1, 1);
        private readonly Timer _renewal;
        private readonly bool _putIfMatch;
        private readonly bool _deleteIfMatch;
        private string? _etag;
        private int _released;

        public S3LockReleaser(IAmazonS3 client, string bucket, string key, string? etag,
            bool putIfMatch, bool deleteIfMatch)
        {
            _client = client;
            _bucket = bucket;
            _key = key;
            _etag = etag;
            _putIfMatch = putIfMatch;
            _deleteIfMatch = deleteIfMatch;
            _renewal = new Timer(_ => _ = RenewAsync(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        }

        internal async Task RenewAsync()
        {
            try
            {
                await _gate.WaitAsync();
                try
                {
                    if (Volatile.Read(ref _released) != 0) return;
                    var expiry = DateTimeOffset.UtcNow.Add(LockLease).ToUnixTimeMilliseconds()
                        .ToString(CultureInfo.InvariantCulture);
                    using var body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(expiry));
                    var request = new PutObjectRequest
                    {
                        BucketName = _bucket,
                        Key = _key,
                        InputStream = body,
                        IfMatch = _putIfMatch ? _etag : null,
                    };
                    var response = await _client.PutObjectAsync(request);
                    _etag = response.ETag;
                }
                finally
                {
                    _gate.Release();
                }
            }
            catch
            {
                // 一時障害は次の更新で再試行する。条件不一致なら所有権を失っているため
                // Dispose時の条件付き削除も失敗し、他所有者のロックは削除しない。
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            _renewal.Dispose();
            _gate.Wait();
            try
            {
                var request = new DeleteObjectRequest
                {
                    BucketName = _bucket,
                    Key = _key,
                    IfMatch = _deleteIfMatch ? _etag : null,
                };
                _client.DeleteObjectAsync(request).GetAwaiter().GetResult();
            }
            catch (AmazonS3Exception ex) when (ex.StatusCode is System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.PreconditionFailed or System.Net.HttpStatusCode.Conflict) { }
            finally
            {
                _gate.Release();
                _gate.Dispose();
            }
        }
    }
}
