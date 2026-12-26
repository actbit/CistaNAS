using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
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
            // Reject incompatible retained rows and all earlier downgrade guards
            // before modifying any schema in this rollback chain.
            migrationBuilder.Sql("""
                DO $$ BEGIN
                    IF EXISTS (SELECT 1 FROM "V8SequentialAdmissions" WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680)
                        OR EXISTS (SELECT 1 FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15)
                        OR EXISTS (SELECT 1 FROM "V8DeltaDrafts") OR EXISTS (SELECT 1 FROM "V8DeltaDraftChunks")
                        OR EXISTS (SELECT 1 FROM "V8NamespaceRenameReceipts" r WHERE NOT EXISTS
                            (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                             AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId"))
                    THEN RAISE EXCEPTION 'V8 retained geometry or history cannot be downgraded'; END IF;
                END $$;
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
