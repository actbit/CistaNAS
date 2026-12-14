using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using Microsoft.Extensions.Caching.Memory;

namespace CistaNAS.Tests;

public sealed class JwtSecurityStampCacheTests
{
    [Fact]
    public void LocalCacheIsDisabledByDefault()
    {
        Assert.Equal(0, JwtSecurityStampCache.GetEffectiveLifetimeSeconds(new CistaNasOptions()));
    }

    [Theory]
    [InlineData("sqlite", 300)]
    [InlineData("SQLITE", 300)]
    [InlineData("postgresql", 0)]
    [InlineData("PostgreSQL", 0)]
    [InlineData("s3", 0)]
    [InlineData("azureblob", 0)]
    [InlineData("gcs", 0)]
    public void OnlyLocalSqliteSupportsExplicitCacheOptIn(string provider, int expected)
    {
        var options = new CistaNasOptions();
        options.Database.Provider = provider;
        options.Auth.JwtSecurityStampCacheSeconds = 300;

        Assert.Equal(expected, JwtSecurityStampCache.GetEffectiveLifetimeSeconds(options));
    }

    [Fact]
    public void Invalidate_ImmediatelyRejectsTheOldStamp()
    {
        using var memory = new MemoryCache(new MemoryCacheOptions());
        var cache = new JwtSecurityStampCache(memory);

        cache.Set("alice", "before", TimeSpan.FromMinutes(5));
        Assert.True(cache.Matches("alice", "before"));

        cache.Invalidate("alice");

        Assert.False(cache.Matches("alice", "before"));
    }
}
