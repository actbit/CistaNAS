using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    public partial class V8AdmissionOnlyCredit : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AdmissionOnlyCreditCatalogRevision",
                table: "V8SequentialAdmissions", type: "INTEGER", nullable: true);
            migrationBuilder.Sql("ALTER TABLE \"V8SequentialAdmissions\" ADD COLUMN \"AdmissionOnlyCreditPriorSetSha256\" BLOB CONSTRAINT \"CK_V8SequentialAdmissions_AdmissionOnlyCredit\" CHECK ((\"AdmissionOnlyCreditCatalogRevision\" IS NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NULL) OR (\"AdmissionOnlyCreditCatalogRevision\" IS NOT NULL AND \"AdmissionOnlyCreditPriorSetSha256\" IS NOT NULL AND length(\"AdmissionOnlyCreditPriorSetSha256\") = 32 AND \"AbsenceObservedCatalogRevision\" IS NOT NULL AND \"AbsenceObservedReferenceSetSha256\" IS NOT NULL AND \"AdmissionOnlyCreditCatalogRevision\" = \"AbsenceObservedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL));");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(name: "CK_V8SequentialAdmissions_AdmissionOnlyCredit",
                table: "V8SequentialAdmissions");
            migrationBuilder.DropColumn(name: "AdmissionOnlyCreditCatalogRevision", table: "V8SequentialAdmissions");
            migrationBuilder.DropColumn(name: "AdmissionOnlyCreditPriorSetSha256", table: "V8SequentialAdmissions");
        }
    }
}
