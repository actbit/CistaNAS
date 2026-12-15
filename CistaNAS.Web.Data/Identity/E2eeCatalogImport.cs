using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

// A verified shadow import only. Nothing serving files or collecting chunks reads
// these tables until a separately validated authoritative-catalog cutover.
public sealed class E2eeCatalogImport
{
    // Scoped to the storage namespace and the immutable volume ID, not its display name.
    public required string Id { get; set; }
    public long CatalogRevision { get; set; }
    public Guid? AuthorityEpoch { get; set; }
    public long? AuthorityBaselineRevision { get; set; }
    public required string SourceSha256 { get; set; }
    public List<E2eeCatalogImportedEntry> Entries { get; set; } = [];

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<E2eeCatalogImport>(e =>
        {
            e.ToTable("E2eeCatalogImports");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasMaxLength(64);
            e.Property(x => x.SourceSha256).HasMaxLength(64);
            e.Property(x => x.CatalogRevision).IsConcurrencyToken();
            e.Property(x => x.AuthorityEpoch).IsConcurrencyToken();
            e.HasMany(x => x.Entries).WithOne().HasForeignKey(x => x.ImportId)
                .OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<E2eeCatalogSaveReceipt>(e =>
        {
            e.ToTable("E2eeCatalogSaveReceipts");
            e.HasKey(x => new { x.ImportId, x.OperationId });
            e.Property(x => x.ImportId).HasMaxLength(64);
            e.Property(x => x.OperationId).HasMaxLength(32);
            e.Property(x => x.RequestSha256).HasMaxLength(64);
            e.Property(x => x.EntryId).HasMaxLength(128);
            e.HasOne<E2eeCatalogImport>().WithMany().HasForeignKey(x => x.ImportId)
                .OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<E2eeCatalogImportedEntry>(e =>
        {
            e.ToTable("E2eeCatalogImportedEntries");
            e.HasKey(x => new { x.ImportId, x.IsDirectory, x.EntryId });
            e.Property(x => x.ImportId).HasMaxLength(64);
            e.Property(x => x.EntryId).HasMaxLength(128);
            e.HasMany(x => x.Chunks).WithOne()
                .HasForeignKey(x => new { x.ImportId, x.IsDirectory, x.EntryId })
                .OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<E2eeCatalogImportedChunk>(e =>
        {
            e.ToTable("E2eeCatalogImportedChunks");
            e.HasKey(x => new { x.ImportId, x.IsDirectory, x.EntryId, x.Index });
            e.Property(x => x.ImportId).HasMaxLength(64);
            e.Property(x => x.EntryId).HasMaxLength(128);
            e.Property(x => x.CiphertextSha256).HasMaxLength(64);
            e.Property(x => x.ObjectId).HasMaxLength(128);
        });
    }
}

public sealed class E2eeCatalogImportedEntry
{
    public required string ImportId { get; set; }
    public required string EntryId { get; set; }
    public bool IsDirectory { get; set; }
    public long ContentGeneration { get; set; }
    // Original entry metadata (including wrapped keys), never plaintext or raw lease tokens.
    public required byte[] Metadata { get; set; }
    public List<E2eeCatalogImportedChunk> Chunks { get; set; } = [];
}

public sealed class E2eeCatalogImportedChunk
{
    public required string ImportId { get; set; }
    public required string EntryId { get; set; }
    public bool IsDirectory { get; set; }
    public int Index { get; set; }
    public required string ObjectId { get; set; }
    public required string CiphertextSha256 { get; set; }
    public int EncryptedLength { get; set; }
    public int Revision { get; set; }
    public int KeyEpoch { get; set; }
}


public sealed class E2eeCatalogSaveReceipt
{
    public required string ImportId { get; set; }
    public required string OperationId { get; set; }
    public required string RequestSha256 { get; set; }
    public required string EntryId { get; set; }
    public long ExpectedGeneration { get; set; }
    public long CommittedGeneration { get; set; }
}
