using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8DifferentialExtendedGeometry : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds",
                table: "V8DeltaDrafts");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds",
                table: "V8DeltaDrafts",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds",
                table: "V8DeltaAdmissions",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Reject incompatible retained geometry before any schema change.
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8DeltaGeometryRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));
                -- Preserve the earlier sequential geometry rollback gate before
                -- any intermediate migration in a multi-step downgrade.
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15;
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "PlaintextLength" > 33554432;
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts";
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaChunks" WHERE "Ordinal" > 31;
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaDraftChunks";
                INSERT INTO V8DeltaGeometryRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                    AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                DROP TABLE V8DeltaGeometryRollbackGuard;
                """);
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds",
                table: "V8DeltaDrafts");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds",
                table: "V8DeltaDrafts",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 33554432 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds",
                table: "V8DeltaAdmissions",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 33554432 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
        }
    }
}
