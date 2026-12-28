using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Only a verified active triple claim may serve the original legacy
/// routes alongside V8. No automatic migration, recovery, or backup on startup.</summary>
internal static class V8MixedLegacyRuntime
{
    internal static async Task PrepareAsync(IServiceProvider services, CistaNasOptions options, CancellationToken ct)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        if (!options.V7.Enabled || !await db.Users.AnyAsync(ct)
            || !(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("Mixed serving requires the existing current-schema PostgreSQL accounts.");
        await ServerVolumePasswordWrapLifecycle.RequireOrdinaryStartupEmptyAsync(db, ct);
        await scope.ServiceProvider.GetRequiredService<E2eeCatalogDbRouter>().ValidateServingConfigurationAsync(ct);
        // Existing server settings may be loaded only from an exact separately
        // pinned deployment file. HTTP settings mutations are refused below.
        string settings = Path.Combine(Path.GetFullPath(options.DataRoot), "cista-settings.json");
        V8NormalReadAdmission.RejectLink(settings);
        string? requested = options.V8.NormalPostgreSqlWriteServing.MixedLegacy.LegacySettingsSha256;
        if (File.Exists(settings))
        {
            if (requested is not { Length: 64 } || !requested.All(Uri.IsHexDigit)
                || new FileInfo(settings).Length > 1024 * 1024)
                throw new InvalidDataException("Explicit bounded legacy settings pin required.");
            scope.ServiceProvider.GetRequiredService<EncryptionSettingsService>().LoadPinnedSettings(requested);
        }
        else if (requested is not null)
            throw new InvalidDataException("Pinned legacy settings are absent.");
        var volumes = scope.ServiceProvider.GetRequiredService<VolumeService>();
        var journals = scope.ServiceProvider.GetRequiredService<JournalService>();
        foreach (string name in await volumes.ListStoredVolumeNamesAsync(ct))
        {
            var header = await volumes.GetStoredHeaderAsync(name, ct);
            if (header.StorageMode != "chunk" || await journals.HasPendingAsync(name))
                throw new InvalidDataException("Mixed serving requires existing chunk-mode legacy volumes and a stopped clean journal.");
        }
        await services.GetRequiredService<V7GroupTransportKeyStore>().RequireRestoreCompleteAsync(options.V7.RestoreId, ct);
    }

    internal static void UseLegacyGuards(WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path;
            // The separate legacy store can be used normally, but maintenance
            // that creates an unpaired backup, changes the binary/configuration,
            // or deletes shared identities is deliberately not exposed.
            bool mutation = !HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method);
            if (mutation && (path.StartsWithSegments("/api/v1/admin") || path.StartsWithSegments("/api/v1/settings")
                || path.StartsWithSegments("/api/v1/auth/setup")
                || HttpMethods.IsDelete(context.Request.Method) && path.StartsWithSegments("/api/v1/account/users")))
            {
                context.Response.StatusCode = StatusCodes.Status409Conflict;
                await context.Response.WriteAsJsonAsync(new { code = "mixed_v8_stopped_operator_required" });
                return;
            }
            if (path.StartsWithSegments("/api/v1/v3") || path.StartsWithSegments("/api/v1/v4")
                || path.StartsWithSegments("/api/v5") || path.StartsWithSegments("/api/v6")
                || context.User.Identity?.IsAuthenticated == true
                   && (path.StartsWithSegments("/api/v1/e2ee") || path.StartsWithSegments("/api/v1/files")
                       || path.StartsWithSegments("/api/v1/volumes") || path.StartsWithSegments("/api/v1/stream"))
                   && context.Request.RouteValues["volumeName"] is string name
                   && name.StartsWith(CistaNAS.Web.Volume.VolumeHeader.GroupPrefix, StringComparison.Ordinal))
            {
                context.Response.StatusCode = StatusCodes.Status410Gone;
                await context.Response.WriteAsJsonAsync(new { code = "v7_client_required" });
                return;
            }
            await next();
        });
    }

    internal static async Task StopAsync(WebApplication app, V8NormalWriteServing writer, CancellationToken ct)
    {
        await writer.Drain.StopAndDrainAsync(ct);
        foreach (var background in app.Services.GetServices<IHostedService>().OfType<BackgroundService>())
        {
            if (background.ExecuteTask is not { } task) continue;
            if (!task.IsCompleted)
            {
                try { await task.WaitAsync(ct); }
                catch (OperationCanceledException) when (task.IsCanceled && !ct.IsCancellationRequested) { }
            }
            if (!task.IsCompleted || task.IsFaulted)
                throw new InvalidOperationException("A mixed legacy hosted writer has not stopped cleanly.");
        }
        await app.Services.GetRequiredService<VolumeService>().DisposeAsync().AsTask().WaitAsync(ct);
        await writer.CloseAfterHostStoppedAsync(ct);
        Console.WriteLine("V8_MIXED_HTTP_AND_LEGACY_WRITERS_DRAINED_ACTIVE_RETAINED");
    }
}
