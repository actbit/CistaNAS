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
        else
        {
            var drain = normalWriter.Drain;
            app.MapV8PinnedFileReads(deployment, objects, writerDrain: drain, useFileReadRateLimit: true, useMetadataReadRateLimit: true);
            app.MapV8SignedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: normalWriter.AdmissionLimits.Inline);
            app.MapV8NamedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: normalWriter.AdmissionLimits.Inline);
            app.MapV8NamedChildAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: normalWriter.AdmissionLimits.Inline);
            app.MapV8NamedDeeperAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: normalWriter.AdmissionLimits.Inline);
            app.MapV8NamedNestedAdmittedFileWrites(deployment, objects, drain, useMetadataReadRateLimit: true, admissionLimits: normalWriter.AdmissionLimits.Inline);
            app.MapV8NamespaceDirectories(deployment, drain);
            app.MapV8NamespaceChildDirectories(deployment, drain);
            app.MapV8NamespaceNestedDirectories(deployment, drain, useMetadataReadRateLimit: true);
            app.MapV8NamespaceRenames(deployment, drain);
            app.MapV8NamespaceUnlinks(deployment, drain);
            app.MapV8NamespaceFileMoves(deployment, drain, useMetadataReadRateLimit: true);
            app.MapV8NamespaceFileUnlinks(deployment, drain, useMetadataReadRateLimit: true);
            app.MapV8NamespaceFileReplacements(deployment, drain, useMetadataReadRateLimit: true);
            app.MapV8DirectoryMutations(deployment, drain, useMetadataReadRateLimit: true);
            app.MapNormalWriterInitialCapacity(deployment, normalWriter.Open, objects, drain, normalWriter.IsNormalHttps, normalWriter.AdmissionLimits);
            if (normalWriter.IsNormalHttps)
            {
                app.MapNormalResolvedSequentialStreams(deployment, normalWriter.Open, objects, explicitlyEnabled: true, writerDrain: drain,
                    writeLimits: normalWriter.AdmissionLimits.Sequential, initialOverlayLimits: normalWriter.AdmissionLimits.Overlay);
                app.MapNormalResolvedDifferentialReplacement(deployment, normalWriter.Open, objects, explicitlyEnabled: true, writerDrain: drain, writeLimits: normalWriter.AdmissionLimits.Delta);
            }
            else
            {
                app.MapPrivateResolvedSequentialStreams(deployment, normalWriter.Open, objects, explicitlyEnabled: true, writerDrain: drain,
                    writeLimits: normalWriter.AdmissionLimits.Sequential, initialOverlayLimits: normalWriter.AdmissionLimits.Overlay);
                app.MapPrivateResolvedDifferentialReplacement(deployment, normalWriter.Open, objects, explicitlyEnabled: true, writerDrain: drain, writeLimits: normalWriter.AdmissionLimits.Delta);
            }
        }
    }
}
