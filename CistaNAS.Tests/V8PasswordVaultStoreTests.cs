using System.Security.Claims;
using System.Security.Cryptography;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V8PasswordVaultStoreTests
{
    [Fact]
    public async Task ScopedOpaqueCasIsExplicitAndRejectsStaleAccountProof()
    {
        using var fixture = new TemporaryDirectory();
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(fixture.Directory.FullName, "vault.sqlite"),
            Pooling = false,
        }.ToString();
        var services = new ServiceCollection().AddLogging();
        services.AddDbContext<AppDbContext>(o => o.UseSqlite(connectionString, b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
        services.AddSingleton<IAuthenticationService, FixtureAuth>();
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.MigrateAsync();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var owner = new ApplicationUser { UserName = "fixture-owner" };
        var another = new ApplicationUser { UserName = "fixture-other" };
        Assert.True((await users.CreateAsync(owner)).Succeeded);
        Assert.True((await users.CreateAsync(another)).Succeeded);
        var deployment = Guid.NewGuid();
        var request = Context(owner);
        Assert.Null(await V8PasswordVaultAccount.ResolveAsync(false, deployment, request, users));
        request.Request.Scheme = "http";
        Assert.Null(await V8PasswordVaultAccount.ResolveAsync(true, deployment, request, users));
        request.Request.Scheme = "https";
        var account = Assert.IsType<V8PasswordVaultAccount>(
            await V8PasswordVaultAccount.ResolveAsync(true, deployment, request, users));
        Assert.Equal(owner.Id, account.AccountId);
        var store = new V8PasswordVaultStore(db);
        Assert.Null(await store.ReadAsync(account));
        var independent = Assert.IsType<V8PasswordVaultAccount>(
            await V8PasswordVaultAccount.ResolveAsync(true, deployment, Context(another), users));
        var elsewhere = Assert.IsType<V8PasswordVaultAccount>(
            await V8PasswordVaultAccount.ResolveAsync(true, Guid.NewGuid(), request, users));

        byte[] first = RandomNumberGenerator.GetBytes(64);
        var captured = first.ToArray();
        byte[] update = RandomNumberGenerator.GetBytes(70);
        Assert.Equal(V8PasswordVaultWrite.Invalid,
            await store.WriteAsync(account, 0, new byte[V8PasswordVaultStore.MaxEnvelopeBytes + 1]));
        Assert.Null(await store.ReadAsync(account));
        Assert.Equal(V8PasswordVaultWrite.Written, await store.WriteAsync(account, 0, first));
        Array.Clear(first);
        Assert.Equal(V8PasswordVaultWrite.Conflict, await store.WriteAsync(account, 0, update));
        Assert.Equal(captured, (await store.ReadAsync(account))!.Envelope);
        Assert.Null(await store.ReadAsync(independent));
        Assert.Null(await store.ReadAsync(elsewhere));
        Assert.Equal(V8PasswordVaultWrite.Conflict, await store.WriteAsync(independent, 1, update));
        Assert.Equal(V8PasswordVaultWrite.Written, await store.WriteAsync(account, 1, update));
        Assert.Equal(V8PasswordVaultWrite.Conflict, await store.WriteAsync(account, 1, first));
        var read = (await store.ReadAsync(account))!;
        Assert.Equal(2, read.Revision);
        Assert.Equal(update, read.Envelope);
        read.Envelope[0] ^= 1;
        Assert.Equal(update, (await store.ReadAsync(account))!.Envelope);
        // Two physical connections, each with a separate DbContext and the same expected revision.
        byte[][] candidates = [RandomNumberGenerator.GetBytes(31), RandomNumberGenerator.GetBytes(47)];
        var rendezvous = new Barrier(2);
        try
        {
            var attempts = candidates.Select(bytes => Task.Run(async () =>
            {
                await using var writerScope = provider.CreateAsyncScope();
                var writer = writerScope.ServiceProvider.GetRequiredService<AppDbContext>();
                await writer.Database.OpenConnectionAsync();
                Assert.True(rendezvous.SignalAndWait(TimeSpan.FromSeconds(15)));
                return await new V8PasswordVaultStore(writer).WriteAsync(account, 2, bytes);
            })).ToArray();
            var outcomes = await Task.WhenAll(attempts);
            var winner = Assert.Single(outcomes.Select((outcome, index) => (outcome, index))
                .Where(x => x.outcome == V8PasswordVaultWrite.Written));
            Assert.Equal(V8PasswordVaultWrite.Conflict, outcomes[1 - winner.index]);
            var committed = Assert.IsType<V8PasswordVaultSnapshot>(await store.ReadAsync(account));
            Assert.Equal(3, committed.Revision);
            Assert.Equal(candidates[winner.index], committed.Envelope);
        }
        finally
        {
            rendezvous.Dispose();
        }

        var beforeConsent = Assert.IsType<V8PasswordVaultSnapshot>(await store.ReadAsync(account));
        Assert.Equal(new V8PasswordVaultConsent(0, false), await store.ReadConsentAsync(account));
        Assert.Null(await store.ReadWithConsentAsync(account, 1));
        Assert.True(await store.TrySetConsentAsync(account, 0, true));
        Assert.False(await store.TrySetConsentAsync(account, 0, true));
        Assert.Equal(beforeConsent.Envelope, (await store.ReadWithConsentAsync(account, 1))!.Envelope);
        Assert.Null(await store.ReadWithConsentAsync(independent, 1));
        Assert.Null(await store.ReadWithConsentAsync(elsewhere, 1));
        await using (var otherDevice = provider.CreateAsyncScope())
        {
            var peer = new V8PasswordVaultStore(otherDevice.ServiceProvider.GetRequiredService<AppDbContext>());
            Assert.True(await peer.TrySetConsentAsync(account, 1, false));
            Assert.Null(await store.ReadWithConsentAsync(account, 1));
            Assert.Equal(V8PasswordVaultWrite.StaleConsent, await store.WriteWithConsentAsync(account, 1, 3, update));
            Assert.True(await peer.TrySetConsentAsync(account, 2, true));
            Assert.Equal(V8PasswordVaultWrite.StaleConsent, await store.WriteWithConsentAsync(account, 1, 3, update));
        }
        var reopened = Assert.IsType<V8PasswordVaultSnapshot>(await store.ReadWithConsentAsync(account, 3));
        Assert.Equal(beforeConsent.Revision, reopened.Revision);
        Assert.Equal(beforeConsent.Envelope, reopened.Envelope);
        Assert.Equal(V8PasswordVaultWrite.Written, await store.WriteWithConsentAsync(account, 3, 3, update));
        Assert.Equal(4, (await store.ReadWithConsentAsync(account, 3))!.Revision);

        byte[] invalidStoredBytes = new byte[V8PasswordVaultStore.MaxEnvelopeBytes + 1];
        Assert.Equal(1, await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE "V8PasswordVaults" SET "Envelope" = {invalidStoredBytes}
            WHERE "DeploymentId" = {deployment} AND "AccountId" = {owner.Id}
            """));
        await Assert.ThrowsAsync<InvalidDataException>(() => store.ReadAsync(account));
        Assert.Null(await store.ReadAsync(independent));
        Assert.True((await users.UpdateSecurityStampAsync(owner)).Succeeded);
        Assert.Null(await V8PasswordVaultAccount.ResolveAsync(true, deployment, request, users));

        HttpContext Context(ApplicationUser user)
        {
            var c = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            c.Request.Scheme = "https";
            c.Items[typeof(FixtureAuth)] = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.Name, user.UserName!), new Claim("secst", user.SecurityStamp!)], "test-fixture"));
            // A different default principal must never replace the JWT-selected account.
            c.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "not-the-bearer")], "cookie"));
            return c;
        }
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        internal DirectoryInfo Directory { get; } = System.IO.Directory.CreateTempSubdirectory("cistanas-vault-test-");
        public void Dispose() => Directory.Delete(recursive: true);
    }

    private sealed class FixtureAuth : IAuthenticationService
    {
        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme)
        {
            Assert.Equal(JwtBearerDefaults.AuthenticationScheme, scheme);
            return Task.FromResult(context.Items.TryGetValue(typeof(FixtureAuth), out var value)
                ? AuthenticateResult.Success(new AuthenticationTicket((ClaimsPrincipal)value!, scheme!))
                : AuthenticateResult.NoResult());
        }

        public Task ChallengeAsync(HttpContext c, string? s, AuthenticationProperties? p) => throw new NotSupportedException();
        public Task ForbidAsync(HttpContext c, string? s, AuthenticationProperties? p) => throw new NotSupportedException();
        public Task SignInAsync(HttpContext c, string? s, ClaimsPrincipal u, AuthenticationProperties? p) => throw new NotSupportedException();
        public Task SignOutAsync(HttpContext c, string? s, AuthenticationProperties? p) => throw new NotSupportedException();
    }
}
