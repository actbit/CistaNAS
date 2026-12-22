using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
Console.WriteLine("Isolated rotation EF design-time program");
public sealed class RotationFixtureFactory : IDesignTimeDbContextFactory<AppDbContext>
{
    public AppDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<AppDbContext>();
        if (Environment.GetEnvironmentVariable("ROTATION_EF_PROVIDER") == "PostgreSql")
            options.UseNpgsql(Environment.GetEnvironmentVariable("ROTATION_EF_PG") ?? throw new InvalidOperationException(),
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
        else
            options.UseSqlite("Data Source=" + (Environment.GetEnvironmentVariable("ROTATION_EF_SQLITE") ?? throw new InvalidOperationException()),
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
        return new AppDbContext(options.Options);
    }
}
