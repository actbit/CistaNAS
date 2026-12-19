using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CistaNAS.Testing;

namespace CistaNAS.Tests;

public sealed class LowApiBudgetFixture : AspireFixture
{
    protected override string ApiRateLimitPerMinute => "4";
}

// The budget belongs to the server and client IP, so this check needs its own app.
[CollectionDefinition("Low API budget", DisableParallelization = true)]
public sealed class LowApiBudgetCollection : ICollectionFixture<LowApiBudgetFixture>;

[Collection("Low API budget")]
public sealed class ApiRateLimitTests(LowApiBudgetFixture fixture)
{
    [Fact]
    public async Task GeneralApiExhaustionReturns429WithoutApplyingTheRejectedWrite()
    {
        using var http = LocalTestHttpClient.Create(fixture.Http.BaseAddress!);
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", fixture.Token);
        const string volume = "ratelimitqa";
        const string files = "/api/v1/files/" + volume + "/";
        using var create = await http.PostAsJsonAsync("/api/v1/volumes",
            new { name = volume, password = AspireFixture.Password, encrypted = true });
        Assert.Equal(HttpStatusCode.Created, create.StatusCode);

        byte[] original = [3, 1, 4, 1, 5];
        using (var content = Binary(original))
        using (var saved = await http.PostAsync(files + "original.bin", content))
            saved.EnsureSuccessStatusCode();

        for (int i = 0; i < 2; i++)
        {
            using var list = await http.GetAsync(files);
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        }

        using var limited = await http.GetAsync(files);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        using var rejectedContent = Binary([9]);
        using var rejected = await http.PostAsync(files + "rejected.bin", rejectedContent);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);

        // Health and direct reads use independent policies.
        using var health = await http.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        using var existing = await http.GetAsync(files + "original.bin");
        Assert.Equal(HttpStatusCode.OK, existing.StatusCode);
        Assert.Equal(original, await existing.Content.ReadAsByteArrayAsync());
        using var absent = await http.GetAsync(files + "rejected.bin");
        Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);
    }

    private static ByteArrayContent Binary(byte[] data)
    {
        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return content;
    }
}
