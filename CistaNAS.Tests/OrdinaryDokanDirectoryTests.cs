using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using DokanNet;

namespace CistaNAS.Tests;

public sealed class OrdinaryDokanDirectoryTests
{
    [Fact]
    public void ListingsProjectOnlyImmediateChildrenFromSharedCatalog()
    {
        using var http = new HttpClient(new Catalog()) { BaseAddress = new Uri("http://127.0.0.1/") };
        using var fs = new CistaNasFileSystem(new CistaNasApiClient(http), "volume");
        var info = new E2eeDiffAppendTests.StubFileInfo();

        Assert.Equal(DokanResult.Success, fs.FindFiles(@"\", out var root, info));
        Assert.Equal(new[] { "alpha", "alpha-other", "beta", "root.txt" },
            root.Select(x => x.FileName).OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal(FileAttributes.Directory, Assert.Single(root, x => x.FileName == "alpha").Attributes);
        Assert.Equal(DokanResult.Success, fs.FindFiles(@"\alpha", out var alpha, info));
        Assert.Equal(11, Assert.Single(alpha, x => x.FileName == "repeated.bin").Length);
        Assert.Equal(FileAttributes.Directory, Assert.Single(alpha, x => x.FileName == "nested").Attributes);
        Assert.Equal(2, alpha.Count);
        Assert.Equal(DokanResult.Success, fs.FindFilesWithPattern(@"\beta", "*.bin", out var beta, info));
        Assert.Equal(22, Assert.Single(beta).Length);
        Assert.Equal("repeated.bin", beta[0].FileName);
        Assert.Equal(DokanResult.Success, fs.FindFiles(@"\alpha\nested", out var nested, info));
        Assert.Equal("deep.txt", Assert.Single(nested).FileName);
        Assert.Equal(DokanResult.PathNotFound, fs.FindFiles(@"\missing", out var missing, info));
        Assert.Empty(missing);
        Assert.Equal(DokanResult.Success, fs.GetFileInformation(@"\alpha", out var directory, info));
        Assert.Equal(FileAttributes.Directory, directory.Attributes);
        Assert.Equal(DokanResult.Success, fs.GetFileInformation(@"\alpha\repeated.bin", out var file, info));
        Assert.Equal(11, file.Length);
    }

    private sealed class Catalog : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("/api/v1/files/volume/", request.RequestUri!.AbsolutePath);
            var rows = new[] { ("alpha/repeated.bin", 11), ("beta/repeated.bin", 22),
                ("alpha/nested/deep.txt", 33), ("alpha-other/repeated.bin", 44), ("root.txt", 55) };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) {
                Content = JsonContent.Create(new { files = rows.Select(x => new { name = x.Item1, length = x.Item2,
                    createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch }) })
            });
        }
    }
}
