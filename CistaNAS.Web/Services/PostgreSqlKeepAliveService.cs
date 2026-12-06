using System.Data;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// PostgreSQL互換DB（CockroachDB等）へ定期的に軽量クエリを送り、
/// アイドル状態によるスケール・停止・リソース削除を避けるバックグラウンドサービス。
/// </summary>
public sealed class PostgreSqlKeepAliveService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeSpan _interval;
    private readonly ILogger<PostgreSqlKeepAliveService> _logger;

    public PostgreSqlKeepAliveService(
        IServiceScopeFactory scopeFactory,
        IOptions<CistaNasOptions> options,
        ILogger<PostgreSqlKeepAliveService> logger)
    {
        _scopeFactory = scopeFactory;
        _interval = TimeSpan.FromSeconds(Math.Clamp(
            options.Value.Database.KeepAliveIntervalSeconds, 0, 86400));
        _logger = logger;
    }

    /// <summary>テストまたは運用用に、キープアライブを1回実行する。</summary>
    public async Task RunOnceAsync(CancellationToken ct = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var connection = db.Database.GetDbConnection();
        bool wasClosed = connection.State != ConnectionState.Open;
        if (wasClosed)
            await connection.OpenAsync(ct);

        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 1";
            await command.ExecuteScalarAsync(ct);
        }
        finally
        {
            if (wasClosed)
                await connection.CloseAsync();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_interval <= TimeSpan.Zero)
        {
            _logger.LogInformation("PostgreSQL互換DBのキープアライブは無効です。");
            return;
        }

        try
        {
            // 起動直後にも1回確認し、以後は設定間隔で実行する。
            await TryRunOnceAsync(stoppingToken);

            using var timer = new PeriodicTimer(_interval);
            while (await timer.WaitForNextTickAsync(stoppingToken))
                await TryRunOnceAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // 正常停止。
        }
    }

    private async Task TryRunOnceAsync(CancellationToken ct)
    {
        try
        {
            await RunOnceAsync(ct);
            _logger.LogDebug("PostgreSQL互換DBのキープアライブを実行しました。");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // DB 一時障害でホスト全体を停止させず、次の周期で再試行する。
            _logger.LogWarning(ex,
                "PostgreSQL互換DBのキープアライブに失敗しました。次の周期で再試行します。");
        }
    }
}
