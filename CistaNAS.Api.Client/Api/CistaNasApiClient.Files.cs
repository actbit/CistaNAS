using System.Net.Http.Json;
using System.Text.Json;

namespace CistaNAS.Client.Api;

/// <summary>ファイル操作の拡張メソッド。</summary>
public static class CistaNasApiClientFiles
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private const string EntryConditionHeader = "X-Cista-Entry-Id";

    private static void WithEntryCondition(HttpRequestMessage request, Guid? expected)
    {
        if (expected is Guid id) request.Headers.Add(EntryConditionHeader, id.ToString("D"));
    }

    private static Guid? ReadEntryId(JsonElement json)
        => json.TryGetProperty("entryId", out var id) && id.ValueKind == JsonValueKind.String
            && id.TryGetGuid(out var value) ? value : null;

    private static string? ReadMetadataEntityTag(JsonElement file)
    {
        Guid? contentId = file.TryGetProperty("contentId", out var content) &&
            content.ValueKind == JsonValueKind.String && content.TryGetGuid(out var id) ? id : null;
        long location = 0;
        if (contentId is null && (!file.TryGetProperty("offset", out var offset) ||
            offset.ValueKind != JsonValueKind.Number || !offset.TryGetInt64(out location)))
            return null;
        return CistaNAS.Shared.Crypto.OrdinaryFileEntityTag.Format(contentId,
            file.GetProperty("createdAt").GetDateTimeOffset(), file.GetProperty("modifiedAt").GetDateTimeOffset(),
            location, file.GetProperty("length").GetInt64(),
            file.TryGetProperty("chunkObjectId", out var key) ? key.GetString() : null);
    }

    public static async Task MoveOrdinaryFileAsync(this CistaNasApiClient client, string volumeName,
        string source, string destination, bool replace, Guid sourceEntryId, Guid destinationEntryId, CancellationToken ct = default)
    {
        using var response = await client._http.PostAsJsonAsync($"/api/v1/file-operations/{Uri.EscapeDataString(volumeName)}/move",
            new { source, destination, replace, sourceEntryId, destinationEntryId }, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ボリューム内のファイル一覧を取得する。</summary>
    public static async Task<List<FileMetadata>> ListFilesAsync(this CistaNasApiClient client, string volumeName, CancellationToken ct = default)
    {
        var http = client._http;
        using var res = await http.GetAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/", ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        var files = json.GetProperty("files");
        var result = new List<FileMetadata>();
        foreach (var f in files.EnumerateArray())
        {
            result.Add(new FileMetadata
            {
                EntryId = ReadEntryId(f),
                ReadEntityTag = ReadMetadataEntityTag(f),
                Name = f.GetProperty("name").GetString()!,
                Length = f.GetProperty("length").GetInt64(),
                CreatedAt = f.GetProperty("createdAt").GetDateTimeOffset(),
                ModifiedAt = f.GetProperty("modifiedAt").GetDateTimeOffset(),
            });
        }
        return result;
    }

    /// <summary>ファイルをアップロードする。</summary>
    public static async Task<FileMetadata> UploadFileAsync(this CistaNasApiClient client, string volumeName, string filePath, byte[] data, Guid? expectedEntryId = null)
    {
        var http = client._http;
        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}") { Content = content };
        WithEntryCondition(request, expectedEntryId);
        using var res = await http.SendAsync(request).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
            EntryId = ReadEntryId(json),
            Name = json.GetProperty("name").GetString()!,
            Length = json.GetProperty("length").GetInt64(),
            CreatedAt = json.GetProperty("createdAt").GetDateTimeOffset(),
            ModifiedAt = json.GetProperty("modifiedAt").GetDateTimeOffset(),
        };
    }

    /// <summary>Replace the same generation returned by a prior range read.</summary>
    public static async Task ReplaceFileIfUnchangedAsync(this CistaNasApiClient client, string volumeName, string filePath,
        byte[] data, FileRangeVersion version, CancellationToken ct = default, Guid? expectedEntryId = null)
    {
        var tag = version.EntityTag ?? throw new InvalidOperationException("A prior range read must supply a file version.");
        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}");
        request.Headers.IfMatch.Add(tag);
        WithEntryCondition(request, expectedEntryId);
        request.Content = new ByteArrayContent(data);
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var response = await client._http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ファイルをアップロードする（Stream 版）。</summary>
    public static async Task<FileMetadata> UploadFileAsync(this CistaNasApiClient client, string volumeName, string filePath, Stream dataStream, Guid? expectedEntryId = null)
    {
        var http = client._http;
        var content = new StreamContent(dataStream);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}") { Content = content };
        WithEntryCondition(request, expectedEntryId);
        using var res = await http.SendAsync(request).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
            EntryId = ReadEntryId(json),
            Name = json.GetProperty("name").GetString()!,
            Length = json.GetProperty("length").GetInt64(),
            CreatedAt = json.GetProperty("createdAt").GetDateTimeOffset(),
            ModifiedAt = json.GetProperty("modifiedAt").GetDateTimeOffset(),
        };
    }

    /// <summary>ファイルをダウンロードする。</summary>
    public static async Task<byte[]> DownloadFileAsync(this CistaNasApiClient client, string volumeName, string filePath)
    {
        var http = client._http;
        var res = await http.GetAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}");
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadAsByteArrayAsync();
    }

    /// <summary>ファイルをダウンロードする（Stream 版）。</summary>
    public static async Task<Stream> DownloadFileStreamAsync(this CistaNasApiClient client, string volumeName, string filePath, CancellationToken ct = default)
    {
        var http = client._http;
        var res = await http.GetAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}", System.Net.Http.HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadAsStreamAsync(ct);
    }

    /// <summary>ファイルを削除する。</summary>
    public static async Task DeleteFileAsync(this CistaNasApiClient client, string volumeName, string filePath)
    {
        var http = client._http;
        var res = await http.DeleteAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}");
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ファイルの一部をダウンロードする（Range リクエスト対応）。</summary>
    public static async Task<byte[]> DownloadFileRangeAsync(this CistaNasApiClient client, string volumeName, string filePath, long offset, int count, CancellationToken ct = default, bool requireExactRange = false, FileRangeVersion? version = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        var http = client._http;
        using var request = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Get,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}");
        request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(offset, checked(offset + count - 1L));
        if (version?.EntityTag is { } known)
            request.Headers.IfMatch.Add(known);
        using var res = await http.SendAsync(request, System.Net.Http.HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (version is not null && res.StatusCode == System.Net.HttpStatusCode.PreconditionFailed)
            throw new IOException("表示中にファイルが置き換えられました。開き直してください。", FileRangeVersion.ConflictHResult);
        if (res.StatusCode == System.Net.HttpStatusCode.RequestedRangeNotSatisfiable)
        {
            if (requireExactRange) throw new EndOfStreamException("要求した読み取り範囲が存在しません。");
            return Array.Empty<byte>();
        }
        res.EnsureSuccessStatusCode();
        // Existing Dokan write paths also handle servers returning full content.
        if (!requireExactRange && version is null) return await res.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        var range = res.Content.Headers.ContentRange;
        long expectedEnd = checked(offset + count - 1L);
        if (!requireExactRange && range?.Length is long totalLength && totalLength > offset)
            expectedEnd = Math.Min(expectedEnd, totalLength - 1);
        if (res.StatusCode != System.Net.HttpStatusCode.PartialContent || range is null ||
            range.From != offset || range.To != expectedEnd)
            throw new InvalidDataException("サーバーが要求した読み取り範囲を返しませんでした。");
        if (version is not null)
            version.Verify(res.Headers.ETag, range.Length);
        int expected = checked((int)(expectedEnd - offset + 1));
        byte[] bytes = await BoundedResponseReader.ReadAsync(res.Content, expected, ct).ConfigureAwait(false);
        if (bytes.Length != expected)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            throw new EndOfStreamException("サーバーが読み取り範囲の全データを返しませんでした。");
        }
        return bytes;
    }

    /// <summary>Pin a complete response and optionally read its payload into preallocated memory.</summary>
    public static async Task<FileRangeVersion> OpenOrdinaryVersionAsync(this CistaNasApiClient client,
        string volume, FileMetadata entry, Memory<byte>? payload, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v1/files/{Uri.EscapeDataString(volume)}/{Uri.EscapeDataString(entry.Name)}",
            HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != System.Net.HttpStatusCode.OK)
            throw new IOException("Expected a complete, generation-tagged file response.");
        var version = new FileRangeVersion(entry.Length);
        version.Verify(response.Headers.ETag, response.Content.Headers.ContentLength);
        if (payload is { } memory)
        {
            if (memory.Length != entry.Length) throw new ArgumentException("Payload length does not match metadata.", nameof(payload));
            await using var body = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await body.ReadExactlyAsync(memory, ct).ConfigureAwait(false);
        }
        return version;
    }

    /// <summary>Publish a file once, without unconditionally replacing an existing name.</summary>
    public static async Task<(FileMetadata Metadata, FileRangeVersion Version)> PutOrdinaryFileAsync(this CistaNasApiClient client,
        string volume, string path, ReadOnlyMemory<byte> data, FileRangeVersion? basis, Guid? expectedEntry,
        CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"/api/v1/files/{Uri.EscapeDataString(volume)}/{Uri.EscapeDataString(path)}");
        if (basis is null)
            request.Headers.IfNoneMatch.Add(System.Net.Http.Headers.EntityTagHeaderValue.Any);
        else
        {
            request.Headers.IfMatch.Add(basis.EntityTag ?? throw new InvalidOperationException("Missing file version."));
            if (expectedEntry is null || expectedEntry == Guid.Empty)
                throw new InvalidOperationException("Missing ordinary file identity.");
            WithEntryCondition(request, expectedEntry);
        }
        request.Content = new ReadOnlyMemoryContent(data);
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var response = await client._http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(ct).ConfigureAwait(false);
        var metadata = new FileMetadata
        {
            EntryId = ReadEntryId(json), Name = json.GetProperty("name").GetString()!,
            Length = json.GetProperty("length").GetInt64(), CreatedAt = json.GetProperty("createdAt").GetDateTimeOffset(),
            ModifiedAt = json.GetProperty("modifiedAt").GetDateTimeOffset(),
        };
        var version = new FileRangeVersion(data.Length);
        version.Verify(response.Headers.ETag, metadata.Length);
        return (metadata, version);
    }

    private static void SetPatchLengthGuard(HttpRequestMessage request, long? minimumExistingLength, long? expectedExistingLength)
    {
        if (expectedExistingLength is long expected)
            // An old server rejects this non-numeric value rather than silently ignoring the guard.
            request.Headers.Add("X-CistaNAS-Minimum-Existing-Length",
                "exact:" + expected.ToString(System.Globalization.CultureInfo.InvariantCulture));
        else if (minimumExistingLength is long minimum)
            request.Headers.Add("X-CistaNAS-Minimum-Existing-Length",
                minimum.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Save every dirty range in one server commit. Never fall back to separate PATCH calls.</summary>
    public static async Task<Guid?> PatchFileBatchAsync(this CistaNasApiClient client, string volumeName, string filePath,
        IReadOnlyList<(long Offset, byte[] Data)> writes, CancellationToken ct = default, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        var segments = FilePatchBatchContent.Normalize(writes);
        using var content = new FilePatchBatchContent(segments);
        // The old endpoint requires an offset. Omitting it means old servers
        // reject the whole request instead of treating this as a normal write.
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}") { Content = content };
        SetPatchLengthGuard(request, minimumExistingLength, expectedExistingLength);
        WithEntryCondition(request, expectedEntryId);
        using var response = await client._http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return response.Headers.TryGetValues(EntryConditionHeader, out var values)
            && Guid.TryParseExact(values.Single(), "D", out var id) ? id : null;
    }

    /// <summary>ファイルの一部を書き込む（差分保存）。PATCH /files/{volume}/{path}?offset=N。</summary>
    public static async Task<FileMetadata> PatchFileRangeAsync(this CistaNasApiClient client, string volumeName, string filePath, long offset, byte[] data, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        var http = client._http;
        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}?offset={offset}") { Content = content };
        SetPatchLengthGuard(request, minimumExistingLength, expectedExistingLength);
        WithEntryCondition(request, expectedEntryId);
        using var res = await http.SendAsync(request).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
            EntryId = ReadEntryId(json),
            Name = json.GetProperty("name").GetString()!,
            Length = json.GetProperty("length").GetInt64(),
            CreatedAt = json.GetProperty("createdAt").GetDateTimeOffset(),
            ModifiedAt = json.GetProperty("modifiedAt").GetDateTimeOffset(),
        };
    }
}

/// <summary>ファイルメタデータ。</summary>
public class FileMetadata
{
    public Guid? EntryId { get; set; }
    public string? ReadEntityTag { get; init; }
    public required string Name { get; set; }
    public long Length { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
}
