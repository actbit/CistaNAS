using CistaNAS.Web.Configuration;
using Microsoft.Extensions.Caching.Memory;

namespace CistaNAS.Web.Services;

/// <summary>
/// JWT の SecurityStamp 検証結果を短時間だけキャッシュする。
/// 単一プロセスのローカル SQLite で明示的に有効化する場合のみ使用する。
/// </summary>
public sealed class JwtSecurityStampCache(IMemoryCache cache)
{
    // AccountService can invalidate only this process's cache. Never trust a
    // cached match if another process can update the shared account database.
    internal static int GetEffectiveLifetimeSeconds(CistaNasOptions options)
        => string.Equals(options.Database.Provider, "sqlite", StringComparison.OrdinalIgnoreCase)
            ? options.Auth.JwtSecurityStampCacheSeconds : 0;

    private const string Prefix = "secst:";

    private static string Key(string username) => Prefix + username;

    public bool Matches(string username, string stamp)
        => cache.TryGetValue(Key(username), out string? cached)
            && string.Equals(cached, stamp, StringComparison.Ordinal);

    public void Set(string username, string stamp, TimeSpan lifetime)
        => cache.Set(Key(username), stamp, new MemoryCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = lifetime,
        });

    public void Invalidate(string username)
        => cache.Remove(Key(username));
}
