using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    public partial class V8NamedInitialAbandonment : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("ALTER TABLE \"V8SequentialAdmissions\" ADD COLUMN \"NamedInitialAbandonedInventorySha256\" BLOB CONSTRAINT \"CK_V8SequentialAdmissions_NamedInitialAbandonment\" CHECK (\"NamedInitialAbandonedInventorySha256\" IS NULL OR (length(\"NamedInitialAbandonedInventorySha256\") = 32 AND \"InitialAuthenticatedName\" IS NOT NULL AND \"InitialCommittedCompact\" IS NULL AND \"InitialOverlayDraftId\" IS NULL AND \"ExpectedGeneration\" = 0 AND \"ReadyCommitSha256\" IS NULL AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedCatalogRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND \"AdmissionOnlyCreditCatalogRevision\" IS NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NULL));");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Refuse to discard the immutable recovery proof on downgrade.
            migrationBuilder.Sql("CREATE TEMP TABLE V8NamedInitialAbandonmentRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));");
            migrationBuilder.Sql("""
                INSERT INTO V8NamedInitialAbandonmentRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "NamedInitialAbandonedInventorySha256" IS NOT NULL;
                DROP TABLE V8NamedInitialAbandonmentRollbackGuard;
                """);
            migrationBuilder.DropCheckConstraint(name: "CK_V8SequentialAdmissions_NamedInitialAbandonment",
                table: "V8SequentialAdmissions");
            migrationBuilder.DropColumn(name: "NamedInitialAbandonedInventorySha256", table: "V8SequentialAdmissions");
        }
    }
}
