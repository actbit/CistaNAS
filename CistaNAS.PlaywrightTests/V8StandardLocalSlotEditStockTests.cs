using CistaNAS.StorageTests;

namespace CistaNAS.PlaywrightTests;

// The regular Linux Chromium suite builds the Web/WASM project already.
// Exercise the real packaged program, not a mocked registration endpoint.
// This setup is independent from the shared Aspire browser fixture.
[CollectionDefinition("V8StandardLocalStock", DisableParallelization = true)]
public sealed class V8StandardLocalStockCollection;

[Collection("V8StandardLocalStock")]
public sealed class V8StandardLocalSlotEditStockTests
{
    [Fact]
    public async Task StandardLocalUnusedSlotEditThroughPackagedWasmAndIndependentRestore()
    {
        // Find the repository from this compiled test assembly, not from user
        // settings or an external deployment. Never attach to an existing server.
        DirectoryInfo? repository = new(AppContext.BaseDirectory);
        while (repository is not null && !File.Exists(Path.Combine(repository.FullName, "CistaNAS.slnx")))
            repository = repository.Parent;
        Assert.NotNull(repository);
        string configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent!.Name;
        Assert.Contains(configuration, new[] { "Debug", "Release" });
        string web = Path.Combine(repository.FullName, "CistaNAS.Web");
        string compiled = Path.Combine(web, "bin", configuration, "net10.0");
        string assets = Path.Combine(web, "wwwroot");
        Assert.True(File.Exists(Path.Combine(compiled, "CistaNAS.Web.dll")));
        Assert.True(File.Exists(Path.Combine(assets, "index.html")));
        Assert.True(Directory.Exists(Path.Combine(assets, "_framework")));
        var root = Directory.CreateTempSubdirectory("cistanas-stock-slot-edit-");
        try
        {
            string package = Path.Combine(root.FullName, "package");
            string proof = Path.Combine(root.FullName, "proof");
            Directory.CreateDirectory(package); Directory.CreateDirectory(proof);
            CopyTree(compiled, package);
            CopyTree(assets, Path.Combine(package, "wwwroot"));
            await V8StandardLocalFirstSetupBrowserTests.VerifyPackagedAsync(proof, Path.Combine(package, "CistaNAS.Web.dll"));

            // Preserve only screenshots from the disposable synthetic UI; never
            // publish the test's database, credentials, server log or key files.
            string results = Path.Combine(repository.FullName, "artifacts", "test-results", "standardlocal-slot-edit");
            Directory.CreateDirectory(results);
            string fixture = Assert.Single(Directory.GetDirectories(proof, "native-v8-setup-browser-*"));
            foreach (string name in new[] { "05-slot-reviewed.png", "06-slot-updated.png", "07-active-slot-reviewed.png", "08-active-slot-updated.png" })
            {
                string image = Path.Combine(fixture, name);
                Assert.True(File.Exists(image));
                File.Copy(image, Path.Combine(results, name), overwrite: true);
            }
        }
        finally { root.Delete(recursive: true); }
    }

    private static void CopyTree(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(source, file);
            string target = Path.Combine(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }
    }
}
