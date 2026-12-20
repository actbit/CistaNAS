using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8SigningIdentityRegistryTests
{
    [Fact]
    public async Task FirstEnrollmentIsOwnedByAccountAndCannotBeReplaced()
    {
        await using var sql = new SqliteConnection("Data Source=:memory:");
        await sql.OpenAsync();
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql).Options;
        await using var db = new AppDbContext(options);
        await db.Database.EnsureCreatedAsync();
        const string owner = "stable-owner-1";
        const string other = "stable-owner-2";
        db.Users.AddRange(new ApplicationUser { Id = owner, UserName = "before" },
            new ApplicationUser { Id = other, UserName = "other" });
        await db.SaveChangesAsync();
        var deployment = Guid.NewGuid();
        var original = V8CommunicationIdentity.CreateEnrollment("safe synthetic enrollment fixture A"u8,
            V8CommunicationIdentity.CreateSalt(), V8CommunicationIdentity.DerivationVersion, deployment, owner);
        var alternative = V8CommunicationIdentity.CreateEnrollment("safe synthetic enrollment fixture B"u8,
            V8CommunicationIdentity.CreateSalt(), V8CommunicationIdentity.DerivationVersion, deployment, owner);
        var sameMetadata = V8CommunicationIdentity.CreateEnrollment("safe synthetic enrollment fixture A"u8,
            original.Salt, original.DerivationVersion, deployment, owner);
        var registry = new V8SigningIdentityRegistry(db);

        Assert.Null(await registry.ReadOwnAsync(deployment, owner, default));
        Assert.Equal(V8EnrollmentResult.Invalid, await registry.RegisterOwnAsync(deployment, other, original, default));
        Assert.Equal(V8EnrollmentResult.Invalid, await registry.RegisterOwnAsync(Guid.NewGuid(), owner, original, default));
        Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, owner, original, default));
        Assert.Equal(V8EnrollmentResult.AlreadyRegistered, await registry.RegisterOwnAsync(deployment, owner, sameMetadata, default));
        Assert.Equal(V8EnrollmentResult.Conflict, await registry.RegisterOwnAsync(deployment, owner, alternative, default));
        Assert.Null(await registry.ReadOwnAsync(deployment, other, default));

        var user = await db.Users.SingleAsync(x => x.Id == owner);
        user.UserName = "after";
        await db.SaveChangesAsync();
        await using var fresh = new AppDbContext(options);
        var stored = Assert.IsType<V8IdentityEnrollment>(await new V8SigningIdentityRegistry(fresh).ReadOwnAsync(deployment, owner, default));
        Assert.Equal(original.Card.Fingerprint, stored.Card.Fingerprint);
        Assert.Equal(original.Signature, stored.Signature);
        Assert.Single(await fresh.V8SigningIdentities.ToListAsync());
    }
}
