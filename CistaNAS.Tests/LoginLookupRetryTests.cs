using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using Npgsql;

namespace CistaNAS.Tests;

public sealed class LoginLookupRetryTests
{
    [Fact]
    public async Task RetriesReadOnlyLookupOnceAfterPostgresShutdown()
    {
        var user = new ApplicationUser();
        var attempts = 0;
        Task<ApplicationUser?> Lookup() => ++attempts == 1
            ? Task.FromException<ApplicationUser?>(new InvalidOperationException("EF wrapper", Shutdown()))
            : Task.FromResult<ApplicationUser?>(user);

        Assert.Same(user, await AuthService.FindLoginUserWithOneRetryAsync(Lookup, default));
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task StopsAndReportsUnavailableAfterSecondConnectionFailure()
    {
        var attempts = 0;
        var refused = new NpgsqlException("connection refused",
            new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused));
        Task<ApplicationUser?> Lookup() => Task.FromException<ApplicationUser?>(
            ++attempts == 1 ? Shutdown() : refused);

        var result = await Assert.ThrowsAsync<LoginLookupUnavailableException>(
            () => AuthService.FindLoginUserWithOneRetryAsync(Lookup, default));
        Assert.Same(refused, result.InnerException);
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task PreservesUnknownUserWithoutRetrying()
    {
        var attempts = 0;
        Task<ApplicationUser?> Lookup()
        {
            attempts++;
            return Task.FromResult<ApplicationUser?>(null);
        }
        Assert.Null(await AuthService.FindLoginUserWithOneRetryAsync(Lookup, default));
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task DoesNotRetryPermanentDatabaseErrors()
    {
        var attempts = 0;
        var denied = new PostgresException("denied", "ERROR", "ERROR", PostgresErrorCodes.InsufficientPrivilege);
        Task<ApplicationUser?> Lookup()
        {
            attempts++;
            return Task.FromException<ApplicationUser?>(denied);
        }
        Assert.Same(denied, await Assert.ThrowsAsync<PostgresException>(
            () => AuthService.FindLoginUserWithOneRetryAsync(Lookup, default)));
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task DoesNotRetryAfterRequestCancellation()
    {
        using var cts = new CancellationTokenSource();
        var attempts = 0;
        Task<ApplicationUser?> Lookup()
        {
            attempts++;
            cts.Cancel();
            return Task.FromException<ApplicationUser?>(Shutdown());
        }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => AuthService.FindLoginUserWithOneRetryAsync(Lookup, cts.Token));
        Assert.Equal(1, attempts);
    }

    private static PostgresException Shutdown()
        => new("database restarting", "FATAL", "FATAL", PostgresErrorCodes.AdminShutdown);
}
