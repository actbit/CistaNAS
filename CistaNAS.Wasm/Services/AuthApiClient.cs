using System.Text.Json;
using CistaNAS.Shared;
using System.Net.Http.Json;
using CistaNAS.Wasm.Models;
using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace CistaNAS.Wasm.Services;

/// <summary>
/// 認証 API クライアント。ログイン・パスワード変更等。
/// </summary>
public sealed class AuthApiClient
{
    private readonly HttpClient _http;

    public AuthApiClient(HttpClient http)
    {
        _http = http;
    }

    /// <summary>ログイン。成功時は JWT レスポンス、失敗時は null。</summary>
    public async Task<LoginResponse?> LoginAsync(string username, string password, CancellationToken ct = default)
    {
        using var request = AuthRequest("/api/v1/auth/login", new LoginRequest(username, password));
        using var response = await _http.SendAsync(request, ct);
        if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized) return null;
        LoginRateLimitException.ThrowIfRateLimited(response);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<LoginResponse>(ct);
    }

    /// <summary>初期セットアップ。管理者アカウント作成。</summary>
    public async Task<bool> SetupAsync(string username, string password, CancellationToken ct = default)
    {
        using var request = AuthRequest("/api/v1/auth/setup", new SetupRequest(username, password));
        using var response = await _http.SendAsync(request, ct);
        if (response.StatusCode == System.Net.HttpStatusCode.Conflict) return false;
        response.EnsureSuccessStatusCode();
        return true;
    }

    private static HttpRequestMessage AuthRequest<T>(string path, T body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        request.SetBrowserRequestOption("redirect", "error");
        request.SetBrowserRequestOption("credentials", "omit");
        request.SetBrowserRequestOption("cache", "no-store");
        return request;
    }

    /// <summary>パスワード変更。</summary>
    public async Task<bool> ChangePasswordAsync(string oldPassword, string newPassword)
    {
        using var response = await _http.PostAsJsonAsync("/api/v1/auth/change-password",
            new ChangePasswordRequest(oldPassword, newPassword));
        if (response.StatusCode == System.Net.HttpStatusCode.Conflict)
        {
            try
            {
                var json = await response.Content.ReadFromJsonAsync<JsonElement>();
                if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("code", out var code)
                    && code.ValueKind == JsonValueKind.String && PasswordRotationErrors.MessageFor(code.GetString()) is { } message)
                    throw new PasswordRotationClientBlockedException(message);
            }
            catch (JsonException) { }
        }
        return response.IsSuccessStatusCode;
    }

    /// <summary>初期セットアップ済みか（ユーザーが存在するか）。</summary>
    public async Task<bool> HasAnyUsersAsync(CancellationToken ct = default)
    {
        try
        {
            using var response = await _http.GetAsync("/api/v1/auth/has-users", ct);
            response.EnsureSuccessStatusCode();
            var result = await response.Content.ReadFromJsonAsync<HasUsersResponse>(ct);
            return result?.HasUsers ?? true;
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            return true; // エラー時はセットアップ済みとみなす
        }
    }

    private sealed record HasUsersResponse(bool HasUsers);
}

internal sealed class PasswordRotationClientBlockedException(string message) : InvalidOperationException(message) { }
