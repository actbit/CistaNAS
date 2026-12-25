using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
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
                type: "INTEGER",
                nullable: true);

            // SQLite supports a CHECK on the new nullable column. Add it in
            // the same transaction instead of rebuilding this existing table
            // (EF AddCheckConstraint would introduce a nontransactional PRAGMA).
            migrationBuilder.Sql("ALTER TABLE \"V8SequentialAdmissions\" ADD COLUMN \"AbsenceObservedReferenceSetSha256\" BLOB CONSTRAINT \"CK_V8SequentialAdmissions_AbsenceObservation\" CHECK ((\"AbsenceObservedCatalogRevision\" IS NULL AND \"AbsenceObservedReferenceSetSha256\" IS NULL) OR (\"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND length(\"AbsenceObservedReferenceSetSha256\") = 32 AND \"AbandonedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedCatalogRevision\" >= \"AbandonedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL));");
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
