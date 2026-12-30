using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services.V8;

namespace CistaNAS.Tests;

public sealed class V8StandardLocalStorageLayoutTests
{
    [Fact]
    public void DefaultLayoutIsSiblingAndDoesNotCreateOrModifyAnything()
    {
        string parent = Path.Combine(Path.GetTempPath(), "cistanas-layout-" + Guid.NewGuid().ToString("N"));
        string legacy = Path.Combine(parent, "data");
        string v8 = Path.Combine(parent, "data.v8");
        var options = new CistaNasOptions { DataRoot = legacy };
        var layout = V8StandardLocalStorageLayout.Resolve(options);
        Assert.Equal(legacy, layout.LegacyRoot);
        Assert.Equal(v8, layout.V8Root);
        Assert.Equal(Path.Combine(legacy, "cista.db"), layout.DatabasePath);
        Assert.False(Directory.Exists(parent));
    }

    [Theory]
    [InlineData("data.v8")]
    [InlineData("data.v8/nested/cista.db")]
    public void DatabaseCannotOverlapTheV8ObjectRoot(string relative)
    {
        string parent = Path.Combine(Path.GetTempPath(), "cistanas-layout-" + Guid.NewGuid().ToString("N"));
        var options = new CistaNasOptions { DataRoot = Path.Combine(parent, "data") };
        options.Database.ConnectionString = Path.Combine(parent, relative);
        Assert.Throws<InvalidDataException>(() => V8StandardLocalStorageLayout.Resolve(options));
        Assert.False(Directory.Exists(parent));
    }

    [Theory]
    [InlineData("../data.v8")]
    [InlineData("../data.v8/nested")]
    [InlineData("..")]
    public void BackupCannotOverlapTheV8ObjectRoot(string relative)
    {
        string parent = Path.Combine(Path.GetTempPath(), "cistanas-layout-" + Guid.NewGuid().ToString("N"));
        var options = new CistaNasOptions { DataRoot = Path.Combine(parent, "data") };
        options.Backup.Enabled = true;
        options.Backup.DestinationPath = relative;
        Assert.Throws<InvalidDataException>(() => V8StandardLocalStorageLayout.Resolve(options));
        Assert.False(Directory.Exists(parent));
    }

    [Theory]
    [InlineData("postgresql", "local")]
    [InlineData("sqlite", "s3")]
    public void UnsupportedProviderCombinationIsNotInferredAsLocal(string database, string storage)
    {
        var options = new CistaNasOptions { DataRoot = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")) };
        options.Database.Provider = database;
        options.Storage.Provider = storage;
        Assert.Throws<InvalidDataException>(() => V8StandardLocalStorageLayout.Resolve(options));
    }
}
