using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8ExpandedInitialOverlayCandidates : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8InitialOverlayDrafts_Geometry", table: "V8InitialOverlayDrafts");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8InitialOverlayDrafts_Geometry", table: "V8InitialOverlayDrafts",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"MaxPlainLength\" BETWEEN 1 AND 68719476736 AND \"MaxCandidates\" BETWEEN 1 AND 8192 AND \"ReservedCiphertextBytes\" > 0");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // An expanded declared budget is part of the durable receipt,
            // even when few pages were staged. Never truncate or rewrite it.
            migrationBuilder.Sql("CREATE TABLE V8InitialOverlayRollbackGuard (Guard INTEGER NOT NULL CHECK (Guard = 0));");
            migrationBuilder.Sql("""
                INSERT INTO V8InitialOverlayRollbackGuard
                SELECT (SELECT COUNT(*) FROM "V8InitialOverlayDrafts" WHERE "MaxCandidates" > 128)
                    + (SELECT COUNT(*) FROM (
                        SELECT "DeploymentId", "VolumeId", "FileId" FROM "V8InitialOverlayCandidates"
                        GROUP BY "DeploymentId", "VolumeId", "FileId" HAVING COUNT(*) > 128
                    ) AS oversized);
                """);
            migrationBuilder.Sql("DROP TABLE V8InitialOverlayRollbackGuard;");
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8InitialOverlayDrafts_Geometry", table: "V8InitialOverlayDrafts");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8InitialOverlayDrafts_Geometry", table: "V8InitialOverlayDrafts",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"MaxPlainLength\" BETWEEN 1 AND 68719476736 AND \"MaxCandidates\" BETWEEN 1 AND 128 AND \"ReservedCiphertextBytes\" > 0");
        }
    }
}
