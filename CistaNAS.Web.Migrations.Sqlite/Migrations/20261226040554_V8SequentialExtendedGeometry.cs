using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8SequentialExtendedGeometry : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialOrdinals_Bounds",
                table: "V8SequentialOrdinals");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialAdmissions_Length",
                table: "V8SequentialAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialOrdinals_Bounds",
                table: "V8SequentialOrdinals",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialAdmissions_Length",
                table: "V8SequentialAdmissions",
                sql: "\"ExpectedPlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ReservedCiphertextBytes\" BETWEEN 44 AND 68721311760");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Reject every retained coordinate that the previous schema cannot
            // represent before SQLite's table rebuild or a later downgrade.
            migrationBuilder.Sql("CREATE TEMP TABLE V8SequentialGeometryRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));");
            migrationBuilder.Sql("""
                INSERT INTO V8SequentialGeometryRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8SequentialGeometryRollbackGuard SELECT COUNT(*) FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15;
                INSERT INTO V8SequentialGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts";
                INSERT INTO V8SequentialGeometryRollbackGuard SELECT COUNT(*) FROM "V8DeltaDraftChunks";
                INSERT INTO V8SequentialGeometryRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                    AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                DROP TABLE V8SequentialGeometryRollbackGuard;
                """);
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialOrdinals_Bounds",
                table: "V8SequentialOrdinals");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialAdmissions_Length",
                table: "V8SequentialAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialOrdinals_Bounds",
                table: "V8SequentialOrdinals",
                sql: "\"Ordinal\" BETWEEN 0 AND 15 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialAdmissions_Length",
                table: "V8SequentialAdmissions",
                sql: "\"ExpectedPlaintextLength\" BETWEEN 0 AND 16777216 AND \"ReservedCiphertextBytes\" BETWEEN 44 AND 16777680");
        }
    }
}
