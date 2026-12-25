using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8SequentialAbsenceObservation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AbsenceObservedCatalogRevision",
                table: "V8SequentialAdmissions",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "AbsenceObservedReferenceSetSha256",
                table: "V8SequentialAdmissions",
                type: "bytea",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialAdmissions_AbsenceObservation",
                table: "V8SequentialAdmissions",
                sql: "(\"AbsenceObservedCatalogRevision\" IS NULL AND \"AbsenceObservedReferenceSetSha256\" IS NULL) OR (\"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND length(\"AbsenceObservedReferenceSetSha256\") = 32 AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedCatalogRevision\" >= \"AbandonedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialAdmissions_AbsenceObservation",
                table: "V8SequentialAdmissions");

            migrationBuilder.DropColumn(
                name: "AbsenceObservedCatalogRevision",
                table: "V8SequentialAdmissions");

            migrationBuilder.DropColumn(
                name: "AbsenceObservedReferenceSetSha256",
                table: "V8SequentialAdmissions");
        }
    }
}
