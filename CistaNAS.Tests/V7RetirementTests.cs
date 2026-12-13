using System.Net;

namespace CistaNAS.Tests;

[Collection("Aspire")]
public class V7RetirementTests(AspireFixture fixture)
{
    [Theory]
    [InlineData("/api/v1/v3/crypto/parameters/alice")]
    [InlineData("/api/v1/v4/crypto/parameters/alice")]
    [InlineData("/api/v5/groups/team/transport-key")]
    [InlineData("/api/v6/group-volumes")]
    public async Task RetiredRoutesReturnGone(string path)
    {
        using var response = await fixture.Http.GetAsync(path);
        Assert.Equal(HttpStatusCode.Gone, response.StatusCode);
        Assert.Contains("v7_client_required", await response.Content.ReadAsStringAsync());
    }
}
