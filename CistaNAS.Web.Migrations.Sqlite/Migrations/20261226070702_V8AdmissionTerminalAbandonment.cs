using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8AdmissionTerminalAbandonment : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGeneration",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddColumn<long>(
                name: "AbandonedCatalogRevision",
                table: "V8DeltaAdmissions",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "AbandonedInventorySha256",
                table: "V8DeltaAdmissions",
                type: "BLOB",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "AbandonedReferenceSetSha256",
                table: "V8DeltaAdmissions",
                type: "BLOB",
                maxLength: 32,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGeneration",
                table: "V8DeltaAdmissions",
                columns: new[] { "DeploymentId", "VolumeId", "FileId", "ExpectedGeneration" },
                unique: true,
                filter: "\"AbandonedCatalogRevision\" IS NULL");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_Terminal",
                table: "V8DeltaAdmissions",
                sql: "(\"AbandonedCatalogRevision\" IS NULL AND \"AbandonedInventorySha256\" IS NULL AND \"AbandonedReferenceSetSha256\" IS NULL)\nOR (NOT \"Committed\" AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedCatalogRevision\" >= \"ExpectedGeneration\"\n    AND \"AbandonedInventorySha256\" IS NOT NULL AND length(\"AbandonedInventorySha256\") = 32\n    AND \"AbandonedReferenceSetSha256\" IS NOT NULL AND length(\"AbandonedReferenceSetSha256\") = 32)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8AdmissionTerminalRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "AbandonedCatalogRevision" IS NOT NULL;
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaOverlayPages";
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15;
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "PlaintextLength" > 33554432;
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaChunks" WHERE "Ordinal" > 31;
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts";
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8DeltaDraftChunks";
                INSERT INTO V8AdmissionTerminalRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                    AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                DROP TABLE V8AdmissionTerminalRollbackGuard;
                """);
            migrationBuilder.DropIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGeneration",
                table: "V8DeltaAdmissions");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_Terminal",
                table: "V8DeltaAdmissions");

            migrationBuilder.DropColumn(
                name: "AbandonedCatalogRevision",
                table: "V8DeltaAdmissions");

            migrationBuilder.DropColumn(
                name: "AbandonedInventorySha256",
                table: "V8DeltaAdmissions");

            migrationBuilder.DropColumn(
                name: "AbandonedReferenceSetSha256",
                table: "V8DeltaAdmissions");

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGeneration",
                table: "V8DeltaAdmissions",
                columns: new[] { "DeploymentId", "VolumeId", "FileId", "ExpectedGeneration" },
                unique: true);
        }
    }
}
