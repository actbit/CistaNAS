using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;

namespace CistaNAS.Shared.Crypto.V6;

public sealed class V6EpochChangedException() : Exception("グループ通信鍵が更新されました。");
public sealed class V6ReadIntegrityChangedException() : IOException("ファイルの確定内容が変更されました。読み取りをやり直してください。");

public static class V6TransferProtocol
{
    public const string EpochHeader = "X-CistaNAS-V6-Group-Key-Epoch";
    public const string ContentGenerationHeader = "X-CistaNAS-V6-Content-Generation";
    public const string EpochChanged = "v6_transport_epoch_changed";
    public const string ReadIntegrityChanged = "v6_read_integrity_changed";

    public static void SetEpoch(HttpRequestMessage request, int epoch)
        => request.Headers.Add(EpochHeader, epoch.ToString(CultureInfo.InvariantCulture));

    public static void SetContentGeneration(HttpRequestMessage request, long generation)
        => request.Headers.Add(ContentGenerationHeader, generation.ToString(CultureInfo.InvariantCulture));

    public static async Task CheckResponseAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            try
            {
                byte[] error = await V6TransferBuffer.ReadAsync(response.Content, 4096, ct);
                using var json = JsonDocument.Parse(error);
                if (json.RootElement.ValueKind == JsonValueKind.Object &&
                    json.RootElement.TryGetProperty("code", out var code) &&
                    code.ValueKind == JsonValueKind.String)
                {
                    if (code.GetString() == EpochChanged) throw new V6EpochChangedException();
                    if (code.GetString() == ReadIntegrityChanged) throw new V6ReadIntegrityChangedException();
                }
            }
            catch (Exception e) when (e is JsonException or InvalidDataException) { }
        }
        response.EnsureSuccessStatusCode();
    }

    // Only the server's explicit pre-commit epoch rejection permits one retry.
    public static async Task<TResult> OnceWithRefreshAsync<TKey, TResult>(TKey first,
        Func<TKey, int> epoch, Func<Task<TKey>> refresh, Func<TKey, Task<TResult>> transfer,
        Func<Task<bool>>? alreadyWritten = null) where TKey : IDisposable
    {
        try { return await transfer(first); }
        catch (V6EpochChangedException)
        {
            using var next = await refresh();
            if (epoch(first) == epoch(next)) throw;
            if (alreadyWritten is not null && await alreadyWritten()) return default!;
            return await transfer(next);
        }
    }

    public static async Task<bool> CheckUploadAsync(HttpClient http, string group, string fileId,
        int index, string lease, int revision, ReadOnlyMemory<byte> inner, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v6/groups/{Uri.EscapeDataString(group)}/files/{Uri.EscapeDataString(fileId)}/chunk-hash/{index}");
        request.Headers.Add("X-CistaNAS-Write-Lease", lease);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await V6TransferBuffer.ReadAsync(response.Content, 4096, ct));
        int stored = doc.RootElement.GetProperty("revision").GetInt32();
        string? hash = doc.RootElement.GetProperty("hash").GetString();
        if (hash is null && stored == 0 && revision == 0) return false;
        if (hash is not null && stored == revision && string.Equals(hash,
            Convert.ToHexString(SHA256.HashData(inner.Span)), StringComparison.OrdinalIgnoreCase)) return true;
        if (hash is { Length: 64 } && revision > 0 && stored == revision - 1) return false;
        throw new HttpRequestException("チャンクが変更されました。", null, HttpStatusCode.Conflict);
    }
}
