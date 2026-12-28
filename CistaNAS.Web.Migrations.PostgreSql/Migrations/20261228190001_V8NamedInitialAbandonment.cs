using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8NamedInitialAbandonment : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(name: "NamedInitialAbandonedInventorySha256",
                table: "V8SequentialAdmissions", type: "bytea", maxLength: 32, nullable: true);
            migrationBuilder.AddColumn<byte[]>(name: "NamedInitialAbandonedLogicalCutSha256",
                table: "V8SequentialAdmissions", type: "bytea", maxLength: 32, nullable: true);
            migrationBuilder.AddCheckConstraint(name: "CK_V8SequentialAdmissions_NamedInitialAbandonment",
                table: "V8SequentialAdmissions", sql: "(\"NamedInitialAbandonedInventorySha256\" IS NULL AND \"NamedInitialAbandonedLogicalCutSha256\" IS NULL) OR (\"NamedInitialAbandonedInventorySha256\" IS NOT NULL AND \"NamedInitialAbandonedLogicalCutSha256\" IS NOT NULL AND length(\"NamedInitialAbandonedLogicalCutSha256\") = 32 AND length(\"NamedInitialAbandonedInventorySha256\") = 32 AND \"InitialAuthenticatedName\" IS NOT NULL AND \"InitialCommittedCompact\" IS NULL AND \"InitialOverlayDraftId\" IS NULL AND \"ExpectedGeneration\" = 0 AND \"ReadyCommitSha256\" IS NULL AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedCatalogRevision\" = \"AbandonedCatalogRevision\" AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND \"AdmissionOnlyCreditCatalogRevision\" IS NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NULL)");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM "V8SequentialAdmissions" WHERE "NamedInitialAbandonedInventorySha256" IS NOT NULL OR "NamedInitialAbandonedLogicalCutSha256" IS NOT NULL)
                    THEN RAISE EXCEPTION 'V8 named initial abandonment proof cannot be dropped';
                    END IF;
                END $$;
                """);
            migrationBuilder.DropCheckConstraint(name: "CK_V8SequentialAdmissions_NamedInitialAbandonment",
                table: "V8SequentialAdmissions");
            migrationBuilder.DropColumn(name: "NamedInitialAbandonedInventorySha256", table: "V8SequentialAdmissions");
            migrationBuilder.DropColumn(name: "NamedInitialAbandonedLogicalCutSha256", table: "V8SequentialAdmissions");
        }
    }
}
