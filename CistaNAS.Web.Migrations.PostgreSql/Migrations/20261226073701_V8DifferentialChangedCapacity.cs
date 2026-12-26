using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8DifferentialChangedCapacity : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds", table: "V8DeltaAdmissions");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds", table: "V8DeltaAdmissions",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 134221328");
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds", table: "V8DeltaDrafts");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds", table: "V8DeltaDrafts",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 134221328");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8DifferentialChangedRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "AbandonedCatalogRevision" IS NOT NULL;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaOverlayPages";
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "PlaintextLength" > 33554432;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaChunks" WHERE "Ordinal" > 31;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts";
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaDraftChunks";
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                    AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts" WHERE "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM (SELECT "DeploymentId", "VolumeId", "FileId", "SaveId" FROM "V8DeltaChunks" WHERE "OriginKind" = 2 GROUP BY "DeploymentId", "VolumeId", "FileId", "SaveId" HAVING COUNT(*) > 16) AS changed;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM (SELECT "DeploymentId", "VolumeId", "FileId", "SaveId" FROM "V8DeltaDraftChunks" GROUP BY "DeploymentId", "VolumeId", "FileId", "SaveId" HAVING COUNT(*) > 16) AS changed;
                INSERT INTO V8DifferentialChangedRollbackGuard SELECT COUNT(*) FROM (
                    SELECT "DeploymentId", "VolumeId", SUM("ReservedCiphertextBytes") AS total FROM (
                        SELECT "DeploymentId", "VolumeId", "ReservedCiphertextBytes" FROM "V8DeltaAdmissions"
                        UNION ALL
                        SELECT "DeploymentId", "VolumeId", "ReservedCiphertextBytes" FROM "V8DeltaDrafts"
                    ) AS reservations GROUP BY "DeploymentId", "VolumeId" HAVING SUM("ReservedCiphertextBytes") > 33555360
                ) AS excessive;
                DROP TABLE V8DifferentialChangedRollbackGuard;
                """);
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds", table: "V8DeltaAdmissions");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_Bounds", table: "V8DeltaAdmissions",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds", table: "V8DeltaDrafts");
            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaDrafts_Bounds", table: "V8DeltaDrafts",
                sql: "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
        }
    }
}
