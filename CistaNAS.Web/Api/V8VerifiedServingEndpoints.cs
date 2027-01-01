using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Api;

/// <summary>Shared V8 normal endpoint registration. Call only after successfully
/// preparing and admitting a verified runtime; never infer admission from configuration.
/// </summary>
internal static class V8VerifiedServingEndpoints
{
    internal static void MapVerifiedV8Serving(this IEndpointRouteBuilder app,
        V8NormalReadAdmission? normalRead, V8NormalWriteServing? normalWriter)
    {
        if (normalRead is null && normalWriter is null)
            throw new InvalidOperationException("A verified V8 serving runtime is required.");
        bool existingControls = normalWriter?.ExistingVolumeControlPlane == true;
        Guid deployment = normalWriter?.DeploymentId ?? normalRead!.DeploymentId;
        IStorageProvider objects = normalWriter?.Storage ?? normalRead!.Storage;
        // A local writer can mutate files in existing independently pinned volumes;
        // enrollment, volume creation, receiver slots and delivery stay read-only.
        app.MapV8SigningIdentity(deployment, readOnly: !existingControls, writerDrain: normalWriter?.Drain, normalReadOnly: normalWriter is null,
            normalLocalWriter: normalWriter is { IsNormalHttps: false }, normalResolvedWriter: normalWriter is { IsNormalHttps: true }, normalExistingVolumeControls: existingControls,
            normalSignedVolumeCreation: normalWriter?.DynamicSignedVolumeCreation == true, normalVaultMode: normalWriter?.VaultOwnerMode, useMetadataReadRateLimit: true, normalSignedOwnerMode: normalWriter?.SignedOwnerMode);
        // A separately opted-in signed creation route retains the independently pinned owner set.
        app.MapV8OwnerVolumes(deployment, readOnly: true, writerDrain: normalWriter?.Drain, normalReadOnly: normalWriter is null,
            normalLocalWriter: normalWriter is { IsNormalHttps: false }, normalResolvedWriter: normalWriter is { IsNormalHttps: true }, normalExistingVolumeControls: existingControls,
            dynamicWriter: normalWriter, useMetadataReadRateLimit: true);
        // These authenticated read-only calls also revalidate on every file open.
        // Use the existing bounded metadata bucket, not the unrelated general IP API window.
        app.MapV8ReceiverSlots(deployment, writerDrain: normalWriter?.Drain, readOnly: !existingControls, useMetadataReadRateLimit: true);
        app.MapV8SlotDelivery(deployment, writerDrain: normalWriter?.Drain, readOnly: !existingControls, useMetadataReadRateLimit: true);
        if (normalWriter?.VaultClaim is { } vaultClaim && normalWriter.VaultOwnerMode is { } vaultMode)
            app.MapVerifiedV8PasswordVault(deployment, normalWriter.Drain, vaultClaim, vaultMode);
        app.MapV8NamespaceReads(deployment, objects, useMetadataReadRateLimit: true);
        if (normalWriter is null)
            app.MapV8PinnedFileReads(deployment, objects, readOnly: true, useMetadataReadRateLimit: true);
        else MapVerifiedWritableRoutes(app, deployment, objects, normalWriter.Drain, normalWriter.Open,
            normalWriter.IsNormalHttps, normalWriter.AdmissionLimits);
    }

    // Already-admitted standard local serving uses the ordinary app's HTTPS,
    // account and V7 routes. The unkeyed provider remains the legacy provider.
    internal static void MapStandardLocalV8Serving(this IEndpointRouteBuilder app, V8StandardLocalServing writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        Guid deployment = writer.DeploymentId;
        IStorageProvider objects = writer.Storage;
        var drain = writer.Drain;
        app.MapV8SigningIdentity(deployment, readOnly: false, writerDrain: drain, normalResolvedWriter: true,
            useMetadataReadRateLimit: true, signedOwnerModeForAccount: writer.OwnerModeForAccount);
        app.MapV8OwnerVolumes(deployment, readOnly: true, writerDrain: drain, normalResolvedWriter: true,
            useMetadataReadRateLimit: true, standardWriter: writer);
        // Navigation hint only. Owner creation remains bound to the
        // verified owner roster. Recipient enrollment/slots and signed
        // attachment mutations use the same exact standard active claim.
        app.MapGet("/api/v8/browser-profile", (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            // Capacity or an unauthenticated owner must never silently
            // select legacy creation; the V8 page checks the signed capability.
            ctx.Response.Headers["X-CistaNAS-V8-Browser-Profile"] = "standard-mixed-signed-create-control-v1";
            ctx.Response.Headers["X-CistaNAS-V8-Control-Plane"] = "existing-volume-control-v1";
            return Results.NoContent();
        });
        app.MapV8ReceiverSlots(deployment, writerDrain: drain, readOnly: false, useMetadataReadRateLimit: true, standardEdit: true);
        app.MapV8SlotDelivery(deployment, writerDrain: drain, readOnly: false, useMetadataReadRateLimit: true);
        app.MapStandardV8PasswordVault(writer);
        app.MapV8NamespaceReads(deployment, objects, useMetadataReadRateLimit: true);
        MapVerifiedWritableRoutes(app, deployment, objects, drain, writer.Open, true, writer.AdmissionLimits, allowInline: false);
    }

    private static void MapVerifiedWritableRoutes(IEndpointRouteBuilder app, Guid deployment, IStorageProvider objects,
        V8SequentialWriterDrain drain, Func<AppDbContext> open, bool normalHttps, V8NormalWriterAdmissionLimits limits, bool allowInline = true)
    {
        app.MapV8PinnedFileReads(deployment, objects, writerDrain: drain, useFileReadRateLimit: true, useMetadataReadRateLimit: true);
        // The ordinary standard path must keep restorable streamed-initial
        // history. Previously qualified isolated modes retain their old routes.
        if (allowInline)
        {
            app.MapV8SignedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: limits.Inline);
            app.MapV8NamedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: limits.Inline);
            app.MapV8NamedChildAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: limits.Inline);
            app.MapV8NamedDeeperAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: limits.Inline);
            app.MapV8NamedNestedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: limits.Inline);
        }
        app.MapV8NamespaceDirectories(deployment, drain);
        app.MapV8NamespaceChildDirectories(deployment, drain);
        app.MapV8NamespaceNestedDirectories(deployment, drain, useMetadataReadRateLimit: true);
        app.MapV8NamespaceRenames(deployment, drain);
        app.MapV8NamespaceUnlinks(deployment, drain);
        app.MapV8NamespaceFileMoves(deployment, drain, useMetadataReadRateLimit: true);
        app.MapV8NamespaceFileUnlinks(deployment, drain, useMetadataReadRateLimit: true);
        app.MapV8NamespaceFileReplacements(deployment, drain, useMetadataReadRateLimit: true);
        app.MapV8DirectoryMutations(deployment, drain, useMetadataReadRateLimit: true);
        app.MapNormalWriterInitialCapacity(deployment, open, objects, drain, normalHttps, limits);
        if (normalHttps)
        {
            app.MapNormalResolvedSequentialStreams(deployment, open, objects, explicitlyEnabled: true, writerDrain: drain,
                writeLimits: limits.Sequential, initialOverlayLimits: limits.Overlay);
            app.MapNormalResolvedDifferentialReplacement(deployment, open, objects, explicitlyEnabled: true, writerDrain: drain, writeLimits: limits.Delta);
        }
        else
        {
            app.MapPrivateResolvedSequentialStreams(deployment, open, objects, explicitlyEnabled: true, writerDrain: drain,
                writeLimits: limits.Sequential, initialOverlayLimits: limits.Overlay);
            app.MapPrivateResolvedDifferentialReplacement(deployment, open, objects, explicitlyEnabled: true, writerDrain: drain, writeLimits: limits.Delta);
        }
    }
}
