using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Api;

// Request-local live authority for explicitly mapped streamed owner endpoints.
// The configured deployment, route coordinates and current account must all
// agree; no owner, pin, generation or volume from the request body is trusted.
internal sealed record V8ResolvedOwnerRequest(V8FileDekContext File, V8SlotSignerPin Pin)
{
    private static readonly object Key = new();

    internal static async Task<bool> TryBindAsync(HttpContext http, Guid deployment, Func<AppDbContext> open)
    {
        if (http.Items.ContainsKey(Key) || http.User.Identity?.IsAuthenticated != true
            || !Guid.TryParse(http.Request.RouteValues["deploymentId"]?.ToString(), out var actualDeployment)
            || actualDeployment != deployment || deployment == Guid.Empty
            || !Guid.TryParse(http.Request.RouteValues["volumeId"]?.ToString(), out var volume) || volume == Guid.Empty
            || !int.TryParse(http.Request.RouteValues["epoch"]?.ToString(), out int epoch) || epoch < 1)
            return false;
        Guid file = Guid.Empty;
        if (http.Request.RouteValues.TryGetValue("fileId", out var rawFile)
            && (!Guid.TryParse(rawFile?.ToString(), out file) || file == Guid.Empty))
            return false;
        var accounts = http.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
        var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, http);
        if (account is null) return false;
        await using var db = open();
        if (!await new V8FileDescriptorStore(db).OwnedCatalog(deployment, volume, account.Id)
            .AsNoTracking().AnyAsync(v => v.KeyEpoch == epoch, http.RequestAborted))
            return false;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, deployment, account.Id, http.RequestAborted);
        if (card is null) return false;
        http.Items.Add(Key, new V8ResolvedOwnerRequest(new(deployment, volume, file, epoch),
            new(account.Id, card.Fingerprint)));
        return true;
    }

    internal static V8ResolvedOwnerRequest Get(HttpContext http)
        => http.Items.TryGetValue(Key, out var value) && value is V8ResolvedOwnerRequest owner
            ? owner : throw new InvalidDataException("The live owner scope was not resolved.");
}
