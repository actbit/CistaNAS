using System.Net.Http.Json;

namespace CistaNAS.Wasm.Services;

/// <summary>管理者向け自動バックアップ API クライアント。</summary>
public sealed class AutoBackupApiClient(HttpClient http)
{
    public async Task<AutoBackupStatus?> GetStatusAsync(CancellationToken ct = default)
    {
        using var response = await http.GetAsync("/api/v1/admin/backup", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<AutoBackupStatus>(cancellationToken: ct);
    }

    public async Task<AutoBackupStatus?> RunOnceAsync(CancellationToken ct = default)
    {
        using var response = await http.PostAsync("/api/v1/admin/backup/run", content: null, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<AutoBackupStatus>(cancellationToken: ct);
    }
}

public sealed record AutoBackupStatus(
    bool Enabled,
    string? DestinationPath,
    int IntervalHours,
    int RetentionCount,
    DateTimeOffset? LastAttemptAt,
    DateTimeOffset? LastSuccessfulBackupAt,
    DateTimeOffset? LastFailureAt,
    string? LastError,
    int ConsecutiveFailures,
    bool IsRunning,
    int? LastObjectCount,
    long? LastBytes,
    bool LastDatabaseIncluded,
    int SnapshotCount);
