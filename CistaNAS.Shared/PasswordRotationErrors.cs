namespace CistaNAS.Shared;

/// <summary>Stable, non-sensitive user actions for safely blocked password rotation.</summary>
public static class PasswordRotationErrors
{
    public const string MigrationRequired = "server_password_wrap_migration_required";
    public const string LockRequired = "server_password_wrap_lock_required";
    public static string? MessageFor(string? code) => code switch
    {
        MigrationRequired => "旧サーバー暗号化ボリュームの安全な鍵管理移行が必要です。現在のパスワードは変更されていません。",
        LockRequired => "対象のサーバー暗号化ボリュームをロックしてからパスワードを変更してください。",
        _ => null
    };
}
