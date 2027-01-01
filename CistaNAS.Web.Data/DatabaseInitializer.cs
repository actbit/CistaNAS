using System.Data;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging;

namespace CistaNAS.Web.Data;

/// <summary>
/// 起動時の DB スキーマ初期化。EF Core マイグレーションを構成プロバイダ
/// (SQLite / PostgreSQL) に応じて自動適用する。
/// </summary>
public static class DatabaseInitializer
{
    /// <summary>履歴テーブルに記録する EF 製品バージョン。</summary>
    private static readonly string ProductVersion =
        typeof(IHistoryRepository).Assembly.GetName().Version!.ToString();

    /// <summary>
    /// マイグレーションを適用してスキーマを最新化する。
    /// EF Migrations 導入以前に <c>EnsureCreated</c> で作られた既存 DB
    /// (アプリケーションテーブルはあるが履歴テーブルがない) は、現在のモデルの
    /// InitialCreate を「適用済み」として記録してから差分マイグレーションを適用する。
    /// 新規 DB はそのまま全マイグレーションを適用する。冪等。
    /// </summary>
    public static async Task InitializeAsync(AppDbContext db, ILogger logger, CancellationToken ct = default)
    {
        string providerName = db.Database.ProviderName
            ?? throw new InvalidOperationException("データベース プロバイダーが構成されていません。");
        // Npgsql パッケージの実際の ProviderName は "Npgsql.EntityFrameworkCore.PostgreSQL"
        // （"Microsoft.EntityFrameworkCore.Npgsql" ではない。誤名だと PostgreSQL 構成の
        //  起動時初期化が必ず失敗する）
        if (providerName is not ("Microsoft.EntityFrameworkCore.Sqlite" or "Npgsql.EntityFrameworkCore.PostgreSQL"))
            throw new InvalidOperationException(
                $"未対応のデータベース プロバイダー: {providerName}. 対応: sqlite, postgresql");

        var history = db.GetService<IHistoryRepository>();

        // CockroachDB は EF の履歴テーブル作成を含むトランザクションを完了させるため、
        // Npgsql の通常の MigrateAsync 経路ではコミット時に "transaction has completed"
        // になる。PostgreSQL互換プロバイダーでは冪等・トランザクションなしのスクリプトを
        // 使い、DDLをCockroachDBの外側トランザクションに置かない。
        if (providerName == "Npgsql.EntityFrameworkCore.PostgreSQL")
        {
            await InitializePostgreSqlDbAsync(db, history, logger, ct);
            return;
        }

        // SQLite の EF migration lock はプロセス強制終了を跨いで残る場合がある。
        // 別プロセスの進行中の migration と中断後の残存 lock はここでは区別できない。
        // どちらも通常起動を拒否し、lock の削除や時間だけに基づく再開は行わない。
        // EF 自身の migration lock による同時実行制御は変更しない。
        if (await HasSqliteMigrationLockAsync(db, ct))
            throw new InvalidOperationException(
                "SQLITE_MIGRATION_LOCK_PRESENT: SQLite のマイグレーションロックが残っています。"
                + "進行中または中断された移行があるため起動を中止しました。"
                + "書き込みを停止し、DB とストレージの整合したバックアップを確認してから管理者が復旧してください。"
                + "ロックは自動削除していません。");

        // レガシー EnsureCreated 由来の DB をベースライン登録
        if (!await history.ExistsAsync(ct) && await HasApplicationTableAsync(db, providerName, ct))
        {
            logger.LogInformation(
                "EF Migrations 導入前に作成された既存 DB を検出。InitialCreate を適用済みとして記録します。");
            await history.CreateAsync(ct);
            string initial = db.Database.GetMigrations().FirstOrDefault()
                ?? throw new InvalidOperationException(
                    "マイグレーション アセンブリに InitialCreate が見つかりません。");
            await db.Database.ExecuteSqlRawAsync(
                history.GetInsertScript(new HistoryRow(initial, ProductVersion)), ct);
        }

        await db.Database.MigrateAsync(ct);
    }

    private static async Task<bool> HasSqliteMigrationLockAsync(AppDbContext db, CancellationToken ct)
    {
        var connection = db.Database.GetDbConnection();
        bool wasClosed = connection.State != ConnectionState.Open;
        if (wasClosed) await connection.OpenAsync(ct);
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '__EFMigrationsLock'";
            if (Convert.ToInt64(await command.ExecuteScalarAsync(ct)) == 0) return false;
            command.CommandText = "SELECT EXISTS (SELECT 1 FROM \"__EFMigrationsLock\")";
            return Convert.ToInt64(await command.ExecuteScalarAsync(ct)) != 0;
        }
        finally
        {
            if (wasClosed) await connection.CloseAsync();
        }
    }

    private static async Task InitializePostgreSqlDbAsync(
        AppDbContext db, IHistoryRepository history, ILogger logger, CancellationToken ct)
    {
        // EnsureCreated 由来の既存DBはInitialCreateをベースライン登録する。
        if (!await history.ExistsAsync(ct) && await HasApplicationTableAsync(
                db, "Npgsql.EntityFrameworkCore.PostgreSQL", ct))
        {
            logger.LogInformation(
                "PostgreSQL互換DB上の既存 DB を検出。InitialCreate を適用済みとして記録します。");
            await db.Database.ExecuteSqlRawAsync(history.GetCreateScript(), ct);
            string initial = db.Database.GetMigrations().FirstOrDefault()
                ?? throw new InvalidOperationException(
                    "マイグレーション アセンブリに InitialCreate が見つかりません。");
            await db.Database.ExecuteSqlRawAsync(
                history.GetInsertScript(new HistoryRow(initial, ProductVersion)), ct);
        }

        if (!await history.ExistsAsync(ct))
        {
            // GetAppliedMigrationsAsync は履歴テーブルを前提とするため、空のDBでも
            // 先にDDLだけをトランザクション外で作成する。
            await db.Database.ExecuteSqlRawAsync(history.GetCreateScript(), ct);
        }

        var migrator = db.GetService<IMigrator>();
        var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToList();
        string? fromMigration = applied.LastOrDefault();
        string? lastMigration = db.Database.GetMigrations().LastOrDefault();
        if (lastMigration is null || lastMigration == fromMigration)
        {
            return;
        }

        // Idempotent=true はPostgreSQL向けにDOブロックを生成するが、CockroachDBは
        // DOブロック内のDDLを未実装のため、適用済みの直後から通常スクリプトを生成する。
        string script = migrator.GenerateScript(
            fromMigration, toMigration: null, MigrationsSqlGenerationOptions.NoTransactions);
        await db.Database.ExecuteSqlRawAsync(script, ct);
    }

    /// <summary>アプリケーション テーブル (Identity の Users) が既に存在するか。</summary>
    private static async Task<bool> HasApplicationTableAsync(
        AppDbContext db, string providerName, CancellationToken ct)
    {
        string sql = providerName switch
        {
            "Microsoft.EntityFrameworkCore.Sqlite" =>
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'Users'",
            "Npgsql.EntityFrameworkCore.PostgreSQL" =>
                "SELECT COUNT(*) FROM information_schema.tables " +
                "WHERE table_schema = current_schema() AND table_name = 'Users'",
            _ => throw new InvalidOperationException($"未対応のデータベース プロバイダー: {providerName}"),
        };

        var conn = db.Database.GetDbConnection();
        bool wasClosed = conn.State != ConnectionState.Open;
        if (wasClosed) await conn.OpenAsync(ct);
        try
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sql;
            var result = await cmd.ExecuteScalarAsync(ct);
            return Convert.ToInt64(result) > 0;
        }
        finally
        {
            if (wasClosed) await conn.CloseAsync();
        }
    }
}
