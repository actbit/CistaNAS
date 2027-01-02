using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CistaNAS.Testing;

namespace CistaNAS.Tests;

// Exercise the actual Program.cs startup, not a test-only validation filter.
[Collection("Aspire")]
public sealed class HttpRequestValidationTests(AspireFixture fixture)
{
    [Fact]
    public async Task AnnotatedRequestDtosAreValidatedAndLegacyMountRemainsCompatible()
    {
        using var anonymous = LocalTestHttpClient.Create(fixture.Http.BaseAddress!);
        using var admin = LocalTestHttpClient.Create(fixture.Http.BaseAddress!);
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", fixture.Token);
        using (var invalid = await anonymous.PostAsJsonAsync("/api/v1/auth/login", new
        {
            username = AspireFixture.Username, password = ""
        }))
            await AssertValidationErrorAsync(invalid, "Password");
        using (var valid = await anonymous.PostAsJsonAsync("/api/v1/auth/login", new
        {
            username = AspireFixture.Username, password = AspireFixture.Password
        }))
            Assert.Equal(HttpStatusCode.OK, valid.StatusCode);

        string user = $"validation-{Guid.NewGuid():N}";
        using (var unauthenticated = await anonymous.PostAsJsonAsync("/api/v1/account/users", new
        {
            username = user, password = "short", role = "user"
        }))
            Assert.Equal(HttpStatusCode.Unauthorized, unauthenticated.StatusCode);
        using (var invalid = await admin.PostAsJsonAsync("/api/v1/account/users", new
        {
            username = user, password = "short", role = "user"
        }))
            await AssertValidationErrorAsync(invalid, "Password");
        using (var oversized = await admin.PostAsJsonAsync("/api/v1/account/users", new
        {
            username = user, password = new string('x', 257), role = "user"
        }))
            await AssertValidationErrorAsync(oversized, "Password");
        using (var oversized = await admin.PostAsJsonAsync("/api/v1/auth/change-password", new
        {
            oldPassword = AspireFixture.Password, newPassword = new string('x', 257)
        }))
            await AssertValidationErrorAsync(oversized, "NewPassword");
        using (var users = await admin.GetAsync("/api/v1/account/users"))
        {
            users.EnsureSuccessStatusCode();
            Assert.DoesNotContain(user, await users.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        string volume = $"validation-{Guid.NewGuid():N}";
        using (var invalid = await admin.PostAsJsonAsync("/api/v1/e2ee/create-volume", new
        {
            volumeName = volume, chunkSize = 4095
        }))
        {
            await AssertValidationErrorAsync(invalid, "ChunkSize", "WrappedMasterKey");
        }
        using (var invalid = await admin.PostAsJsonAsync("/api/v1/volumes", new
        {
            name = new string('v', 65), password = AspireFixture.Password, encrypted = true
        }))
            await AssertValidationErrorAsync(invalid, "Name");
        using (var created = await admin.PostAsJsonAsync("/api/v1/volumes", new
        {
            name = volume, password = AspireFixture.Password, encrypted = true
        }))
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        using (var invalid = await admin.PostAsJsonAsync($"/api/v1/volumes/{volume}/grant", new
        {
            targetUsername = user, targetPassword = "", granterPassword = ""
        }))
        {
            await AssertValidationErrorAsync(invalid, "TargetPassword", "GranterPassword");
        }
        using (var locked = await admin.PostAsync($"/api/v1/volumes/{volume}/lock", null))
            Assert.Equal(HttpStatusCode.NoContent, locked.StatusCode);
        // Desktop and CLI do not send the optional legacy username or volume name.
        using (var mounted = await admin.PostAsJsonAsync($"/api/v1/volumes/{volume}/mount",
            new { password = AspireFixture.Password }))
            Assert.Equal(HttpStatusCode.OK, mounted.StatusCode);
    }

    private static async Task AssertValidationErrorAsync(HttpResponseMessage response, params string[] properties)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(problem.TryGetProperty("errors", out var errors));
        // HttpContent may own a non-rewindable stream; parse each response once
        // and assert all required property errors against that single document.
        foreach (var property in properties)
            Assert.Contains(errors.EnumerateObject(), error =>
                error.Name.Equals(property, StringComparison.OrdinalIgnoreCase)
                || error.Name.EndsWith("." + property, StringComparison.OrdinalIgnoreCase));
    }
}
