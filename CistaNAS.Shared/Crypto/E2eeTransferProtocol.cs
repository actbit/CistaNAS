using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace CistaNAS.Shared.Crypto;

/// <summary>v1 E2EE の読み取りスナップショット検証に使う共通HTTP定義。</summary>
public static class E2eeTransferProtocol
{
    public const string ContentGenerationHeader = "X-CistaNAS-Content-Generation";
    public const string SaveReceiptVersionHeader = "X-CistaNAS-Save-Receipt-Version";
    public const string SaveAuthorityEpochHeader = "X-CistaNAS-Save-Authority-Epoch";
    public const string CommittedSaveIdHeader = "X-CistaNAS-Committed-Save-Id";
    public const string ReadIntegrityChanged = "e2ee_read_content_generation_changed";
    public const string SaveAuthorityChanged = "e2ee_save_authority_changed";

    public static void SetContentGeneration(HttpRequestMessage request, long generation)
        => request.Headers.Add(ContentGenerationHeader,
            generation.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public static async Task CheckResponseAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            byte[]? error = null;
            try
            {
                error = await response.Content.ReadAsByteArrayAsync(ct);
                using var json = JsonDocument.Parse(error);
                if (json.RootElement.ValueKind == JsonValueKind.Object
                    && json.RootElement.TryGetProperty("code", out var code)
                    && code.ValueKind == JsonValueKind.String)
                {
                    if (code.GetString() == ReadIntegrityChanged)
                        throw new E2eeReadIntegrityChangedException();
                    if (code.GetString() == SaveAuthorityChanged)
                        throw new E2eeSaveAuthorityChangedException();
                }
            }
            catch (JsonException) { }
            finally
            {
                if (error is not null) CryptographicOperations.ZeroMemory(error);
            }
        }

        response.EnsureSuccessStatusCode();
    }
}

/// <summary>読み取り開始後にファイルの確定内容が変わった場合のクライアント側エラー。</summary>
public sealed class E2eeReadIntegrityChangedException()
    : IOException("読み取り中にファイルの確定内容が変更されました。再読み込みしてください。");

public sealed class E2eeSaveAuthorityChangedException()
    : IOException("The E2EE save belongs to a different authority epoch. Reopen the volume.");
