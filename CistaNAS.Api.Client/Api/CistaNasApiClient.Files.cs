using System.Net.Http.Json;
using System.Text.Json;

namespace CistaNAS.Client.Api;

/// <summary>ファイル操作の拡張メソッド。</summary>
public static class CistaNasApiClientFiles
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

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
                Name = f.GetProperty("name").GetString()!,
                Length = f.GetProperty("length").GetInt64(),
                CreatedAt = f.GetProperty("createdAt").GetDateTimeOffset(),
                ModifiedAt = f.GetProperty("modifiedAt").GetDateTimeOffset(),
            });
        }
        return result;
    }

    /// <summary>ファイルをアップロードする。</summary>
    public static async Task<FileMetadata> UploadFileAsync(this CistaNasApiClient client, string volumeName, string filePath, byte[] data)
    {
        var http = client._http;
        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        var res = await http.PostAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}", content);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
            Name = json.GetProperty("name").GetString()!,
            Length = json.GetProperty("length").GetInt64(),
            CreatedAt = json.GetProperty("createdAt").GetDateTimeOffset(),
            ModifiedAt = json.GetProperty("modifiedAt").GetDateTimeOffset(),
        };
    }

    /// <summary>Replace the same generation returned by a prior range read.</summary>
    public static async Task ReplaceFileIfUnchangedAsync(this CistaNasApiClient client, string volumeName, string filePath,
        byte[] data, FileRangeVersion version, CancellationToken ct = default)
    {
        var tag = version.EntityTag ?? throw new InvalidOperationException("A prior range read must supply a file version.");
        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}");
        request.Headers.IfMatch.Add(tag);
        request.Content = new ByteArrayContent(data);
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var response = await client._http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ファイルをアップロードする（Stream 版）。</summary>
    public static async Task<FileMetadata> UploadFileAsync(this CistaNasApiClient client, string volumeName, string filePath, Stream dataStream)
    {
        var http = client._http;
        var content = new StreamContent(dataStream);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        var res = await http.PostAsync($"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}", content);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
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
            throw new IOException("表示中にファイルが置き換えられました。開き直してください。");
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
            version.Verify(res.Headers.ETag);
        int expected = checked((int)(expectedEnd - offset + 1));
        byte[] bytes = await BoundedResponseReader.ReadAsync(res.Content, expected, ct).ConfigureAwait(false);
        if (bytes.Length != expected)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            throw new EndOfStreamException("サーバーが読み取り範囲の全データを返しませんでした。");
        }
        return bytes;
    }

    private static void SetPatchLengthGuard(HttpRequestMessage request, long? minimumExistingLength)
    {
        if (minimumExistingLength is long minimum)
            request.Headers.Add("X-CistaNAS-Minimum-Existing-Length",
                minimum.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Save every dirty range in one server commit. Never fall back to separate PATCH calls.</summary>
    public static async Task PatchFileBatchAsync(this CistaNasApiClient client, string volumeName, string filePath,
        IReadOnlyList<(long Offset, byte[] Data)> writes, CancellationToken ct = default, long? minimumExistingLength = null)
    {
        var segments = FilePatchBatchContent.Normalize(writes);
        using var content = new FilePatchBatchContent(segments);
        // The old endpoint requires an offset. Omitting it means old servers
        // reject the whole request instead of treating this as a normal write.
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}") { Content = content };
        SetPatchLengthGuard(request, minimumExistingLength);
        using var response = await client._http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ファイルの一部を書き込む（差分保存）。PATCH /files/{volume}/{path}?offset=N。</summary>
    public static async Task<FileMetadata> PatchFileRangeAsync(this CistaNasApiClient client, string volumeName, string filePath, long offset, byte[] data, long? minimumExistingLength = null)
    {
        var http = client._http;
        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            $"/api/v1/files/{Uri.EscapeDataString(volumeName)}/{Uri.EscapeDataString(filePath)}?offset={offset}") { Content = content };
        SetPatchLengthGuard(request, minimumExistingLength);
        using var res = await http.SendAsync(request);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new FileMetadata
        {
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
    public required string Name { get; set; }
    public long Length { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
}
