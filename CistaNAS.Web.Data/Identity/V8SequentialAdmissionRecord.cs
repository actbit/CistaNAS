using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Private v1 sequential reservation and verified-ready receipt; never a visible file descriptor.</summary>
public sealed class V8SequentialAdmissionRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public required string OwnerId { get; set; }
    public int FormatVersion { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public long ExpectedPlaintextLength { get; set; }
    public long ReservedCiphertextBytes { get; set; }
    public byte[]? ReadyCommitSha256 { get; set; }
    // Exact enrolled signed opaque G1 name, bound before any object staging.
    public byte[]? InitialAuthenticatedName { get; set; }
    // Preserved exact compact G1 proof before the canonical pointer may advance.
    public byte[]? InitialCommittedCompact { get; set; }
    public Guid? InitialOverlayDraftId { get; set; }
    // Non-null only for a stopped operator's irreversible choice to leave this
    // non-ready reservation unpublished. Neither bytes nor capacity are reclaimed.
    public long? AbandonedCatalogRevision { get; set; }
    public long? AbandonedPriorRevision { get; set; }
    // Stopped, independently verified admission-only absence observation.
    // This is not a retention certificate or reservation credit.
    public long? AbsenceObservedCatalogRevision { get; set; }
    public byte[]? AbsenceObservedReferenceSetSha256 { get; set; }
    // Private stopped accounting certificate for one admission-only reservation.
    // The historical reservation and operation ID remain retained.
    public long? AdmissionOnlyCreditCatalogRevision { get; set; }
    public byte[]? AdmissionOnlyCreditPriorSetSha256 { get; set; }
    // Exact stopped same-cut proof for one never-staged directly named G1.
    // The initial reservation remains charged; this is not the legacy credit marker.
    public byte[]? NamedInitialAbandonedInventorySha256 { get; set; }
    public byte[]? NamedInitialAbandonedLogicalCutSha256 { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8SequentialAdmissionRecord>(row =>
        {
            row.ToTable("V8SequentialAdmissions", table =>
            {
                table.HasCheckConstraint("CK_V8SequentialAdmissions_Version", "\"FormatVersion\" = 1");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_Scope", "\"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" >= 0");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_Abandonment",
                    "(\"AbandonedCatalogRevision\" IS NULL AND \"AbandonedPriorRevision\" IS NULL) OR "
                    + "(\"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" IS NOT NULL "
                    + "AND \"AbandonedPriorRevision\" >= 0 AND \"AbandonedPriorRevision\" <= \"AbandonedCatalogRevision\" "
                    + "AND \"ReadyCommitSha256\" IS NULL)");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_AbsenceObservation",
                    "(\"AbsenceObservedCatalogRevision\" IS NULL AND \"AbsenceObservedReferenceSetSha256\" IS NULL) OR "
                    + "(\"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL "
                    + "AND length(\"AbsenceObservedReferenceSetSha256\") = 32 AND \"AbandonedCatalogRevision\" IS NOT NULL "
                    + "AND \"AbsenceObservedCatalogRevision\" >= \"AbandonedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL)");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_AdmissionOnlyCredit",
                    "(\"AdmissionOnlyCreditCatalogRevision\" IS NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NULL) OR (\"AdmissionOnlyCreditCatalogRevision\" IS NOT NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NOT NULL AND length(\"AdmissionOnlyCreditPriorSetSha256\") = 32 AND \"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND \"AdmissionOnlyCreditCatalogRevision\" = \"AbsenceObservedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL)");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_NamedInitialAbandonment",
                    "(\"NamedInitialAbandonedInventorySha256\" IS NULL AND \"NamedInitialAbandonedLogicalCutSha256\" IS NULL) OR (\"NamedInitialAbandonedInventorySha256\" IS NOT NULL AND \"NamedInitialAbandonedLogicalCutSha256\" IS NOT NULL AND length(\"NamedInitialAbandonedLogicalCutSha256\") = 32 AND length(\"NamedInitialAbandonedInventorySha256\") = 32 AND \"InitialAuthenticatedName\" IS NOT NULL AND \"InitialCommittedCompact\" IS NULL AND \"InitialOverlayDraftId\" IS NULL AND \"ExpectedGeneration\" = 0 AND \"ReadyCommitSha256\" IS NULL AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedCatalogRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND \"AdmissionOnlyCreditCatalogRevision\" IS NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NULL)");
                table.HasCheckConstraint("CK_V8SequentialAdmissions_Length",
                    "\"ExpectedPlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ReservedCiphertextBytes\" BETWEEN 44 AND 68721311760");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            row.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.OwnerId).IsRequired().HasMaxLength(256);
            row.Property(r => r.ReadyCommitSha256).HasMaxLength(32);
            row.Property(r => r.InitialAuthenticatedName).HasMaxLength(8192);
            row.Property(r => r.InitialCommittedCompact).HasMaxLength(128 * 1024);
            row.Property(r => r.AbsenceObservedReferenceSetSha256).HasMaxLength(32);
            row.Property(r => r.AdmissionOnlyCreditPriorSetSha256).HasMaxLength(32);
            row.Property(r => r.NamedInitialAbandonedInventorySha256).HasMaxLength(32);
            row.Property(r => r.NamedInitialAbandonedLogicalCutSha256).HasMaxLength(32);
        });
        builder.Entity<V8SequentialOrdinalRecord>(row =>
        {
            row.ToTable("V8SequentialOrdinals", table => table.HasCheckConstraint("CK_V8SequentialOrdinals_Bounds",
                "\"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" BETWEEN 28 AND 1048620"));
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId, r.Ordinal });
            row.HasOne(r => r.Admission).WithMany()
                .HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.CiphertextSha256).IsRequired().HasMaxLength(32);
        });
    }
}

public sealed class V8SequentialOrdinalRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public int Ordinal { get; set; }
    public int CiphertextLength { get; set; }
    public required byte[] CiphertextSha256 { get; set; }
    public V8SequentialAdmissionRecord Admission { get; set; } = null!;
}
