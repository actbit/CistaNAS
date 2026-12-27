using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8ExpandedDifferentialHistory : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaOverlayPages_Geometry",
                table: "V8DeltaOverlayPages");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_V1",
                table: "V8DeltaDrafts");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaOverlayPages_Geometry",
                table: "V8DeltaOverlayPages",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 257 AND \"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_V1",
                table: "V8DeltaDrafts",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 257");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 256 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 256 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 257");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Refuse any rollback that cannot represent retained generations
            // or revisions. Also refuse a volume-wide retained set above the
            // earlier verifier's 32 admission/draft bound even if each file
            // separately has a small generation. No history is discarded.
            migrationBuilder.Sql("CREATE TABLE V8ExpandedHistoryRollbackGuard (Guard INTEGER NOT NULL CHECK (Guard = 0));");
            migrationBuilder.Sql("""
                INSERT INTO V8ExpandedHistoryRollbackGuard
                SELECT (SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "ExpectedGeneration" > 33)
                    + (SELECT COUNT(*) FROM "V8DeltaDrafts" WHERE "ExpectedGeneration" > 33)
                    + (SELECT COUNT(*) FROM "V8DeltaOverlayPages" WHERE "ExpectedGeneration" > 33)
                    + (SELECT COUNT(*) FROM "V8DeltaChunks" WHERE "Revision" > 32)
                    + (SELECT COUNT(*) FROM "V8DeltaDraftChunks" WHERE "Revision" > 32)
                    + (SELECT COUNT(*) FROM (
                        SELECT "DeploymentId", "VolumeId" FROM (
                            SELECT "DeploymentId", "VolumeId" FROM "V8DeltaAdmissions"
                            UNION ALL SELECT "DeploymentId", "VolumeId" FROM "V8DeltaDrafts"
                        ) AS retained GROUP BY "DeploymentId", "VolumeId" HAVING COUNT(*) > 32
                    ) AS oversized);
                """);
            migrationBuilder.Sql("DROP TABLE V8ExpandedHistoryRollbackGuard;");
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaOverlayPages_Geometry",
                table: "V8DeltaOverlayPages");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_V1",
                table: "V8DeltaDrafts");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaOverlayPages_Geometry",
                table: "V8DeltaOverlayPages",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33 AND \"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_V1",
                table: "V8DeltaDrafts",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDraftChunks_Bounds",
                table: "V8DeltaDraftChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33");
        }
    }
}
