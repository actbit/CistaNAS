using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Xunit;

namespace CistaNAS.Tests;

public sealed class AuthCounterConsistencyTests
{
    [Fact]
    public async Task StaleCounterResetCannotIssueToken()
    {
        // The ordinary storage suite must always execute SQLite. A separate
        // explicitly supplied empty local PostgreSQL fixture additionally
        // executes the same assertions, without introducing a skipped test
        // into the strict hosted report inventory.
        await VerifyStaleCounterResetAsync(null);
        string? connection = Environment.GetEnvironmentVariable("CISTANAS_QA_AUTH_COUNTER_PG");
        if (string.IsNullOrWhiteSpace(connection)) return;
        var options = new NpgsqlConnectionStringBuilder(connection!) { Pooling = false };
        Assert.Equal("127.0.0.1", options.Host);
        Assert.StartsWith("qa_auth_counter_", options.Database);
        await using (var db = new NpgsqlConnection(options.ConnectionString))
        {
            await db.OpenAsync();
            await using var check = new NpgsqlCommand("SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'", db);
            Assert.Equal(0L, (long)(await check.ExecuteScalarAsync())!);
        }
        await VerifyStaleCounterResetAsync(options.ConnectionString);
    }

    private static async Task VerifyStaleCounterResetAsync(string? connection)
    {
        var (services, dataRoot) = TestHelper.BuildTestServices(postgresConnection: connection);
        try
        {
            await using var originalScope = services.CreateAsyncScope();
            var accounts = originalScope.ServiceProvider.GetRequiredService<AccountService>();
            var originalManager = originalScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var originalAuth = originalScope.ServiceProvider.GetRequiredService<AuthService>();
            await accounts.CreateInitialAdminAsync("qa-admin", "fixture-password");
            var stale = Assert.IsType<ApplicationUser>(await accounts.FindAsync("qa-admin"));
            Assert.True((await originalManager.AccessFailedAsync(stale)).Succeeded);
            Assert.Equal(1, stale.AccessFailedCount);
            string? staleStamp = stale.ConcurrencyStamp;
            string? currentStamp;

            // A concurrent attempt commits a new Identity counter/stamp in
            // a separate DB scope. The first scope still holds the old tracked
            // user; its reset must lose the optimistic concurrency check.
            await using (var concurrentScope = services.CreateAsyncScope())
            {
                var manager = concurrentScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var current = Assert.IsType<ApplicationUser>(await manager.FindByNameAsync("qa-admin"));
                Assert.True((await manager.AccessFailedAsync(current)).Succeeded);
                Assert.Equal(2, current.AccessFailedCount);
                currentStamp = current.ConcurrencyStamp;
                Assert.NotEqual(staleStamp, currentStamp);
            }
            Assert.Equal(staleStamp, stale.ConcurrencyStamp);
            Assert.True(await originalAuth.AuthenticateAsync("qa-admin", "fixture-password") is null,
                "A stale authentication-counter reset must not issue a token.");

            await using var freshScope = services.CreateAsyncScope();
            var freshAccounts = freshScope.ServiceProvider.GetRequiredService<AccountService>();
            var freshAuth = freshScope.ServiceProvider.GetRequiredService<AuthService>();
            var fresh = Assert.IsType<ApplicationUser>(await freshAccounts.FindAsync("qa-admin"));
            Assert.Equal(2, fresh.AccessFailedCount);
            Assert.Equal(currentStamp, fresh.ConcurrencyStamp);
            Assert.NotNull(await freshAuth.AuthenticateAsync("qa-admin", "fixture-password"));
            await using var finalScope = services.CreateAsyncScope();
            var finalAccounts = finalScope.ServiceProvider.GetRequiredService<AccountService>();
            var finalManager = finalScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var beforeLockout = Assert.IsType<ApplicationUser>(await finalAccounts.FindAsync("qa-admin"));
            Assert.Equal(0, beforeLockout.AccessFailedCount);
            Assert.True((await finalManager.SetLockoutEnabledAsync(beforeLockout, true)).Succeeded);
            Assert.True((await finalManager.AccessFailedAsync(beforeLockout)).Succeeded);
            Assert.False(await finalManager.IsLockedOutAsync(beforeLockout));
            var end = DateTimeOffset.UtcNow.AddMinutes(10);
            await using (var lockoutScope = services.CreateAsyncScope())
            {
                var manager = lockoutScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var user = Assert.IsType<ApplicationUser>(await manager.FindByNameAsync("qa-admin"));
                Assert.True((await manager.SetLockoutEndDateAsync(user, end)).Succeeded);
                Assert.True(await manager.IsLockedOutAsync(user));
            }
            var staleLockoutAuth = finalScope.ServiceProvider.GetRequiredService<AuthService>();
            Assert.True(await staleLockoutAuth.AuthenticateAsync("qa-admin", "fixture-password") is null,
                "A stale pre-lockout authentication state must not issue a token after a failed reset.");
            await using var lockedScope = services.CreateAsyncScope();
            var lockedManager = lockedScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var lockedAuth = lockedScope.ServiceProvider.GetRequiredService<AuthService>();
            var locked = Assert.IsType<ApplicationUser>(await lockedManager.FindByNameAsync("qa-admin"));
            Assert.True(await lockedManager.IsLockedOutAsync(locked));
            Assert.Equal(1, locked.AccessFailedCount);
            Assert.True(await lockedAuth.AuthenticateAsync("qa-admin", "fixture-password") is null);
            Console.WriteLine($"AUTH_COUNTER_STALE_RESET_REFUSED FRESH_LOGIN_PASSED CONCURRENT_LOCKOUT_RETAINED PROVIDER={(connection is null ? "SQLITE" : "NATIVE_PG")}");
        }
        finally
        {
            if (services is IAsyncDisposable asyncDisposable) await asyncDisposable.DisposeAsync();
            else if (services is IDisposable disposable) disposable.Dispose();
            try { Directory.Delete(dataRoot, recursive: true); } catch (IOException) { }
        }
    }
}
