using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8RepeatedDifferentialManifest : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Origin",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Origin",
                table: "V8DeltaChunks",
                sql: "(\"OriginKind\" = 1 AND \"Revision\" = 0 AND \"OriginSaveId\" <> \"SaveId\") OR (\"OriginKind\" = 2 AND \"OriginSaveId\" = \"SaveId\") OR (\"OriginKind\" = 3 AND \"OriginSaveId\" <> \"SaveId\")");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaChunks_Origin",
                table: "V8DeltaChunks");

            migrationBuilder.DropCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Bounds",
                table: "V8DeltaChunks",
                sql: "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 1 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaChunks_Origin",
                table: "V8DeltaChunks",
                sql: "(\"OriginKind\" = 1 AND \"Revision\" = 0 AND \"OriginSaveId\" <> \"SaveId\") OR (\"OriginKind\" = 2 AND \"OriginSaveId\" = \"SaveId\")");

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8DeltaAdmissions_V1",
                table: "V8DeltaAdmissions",
                sql: "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" = 2");
        }
    }
}
