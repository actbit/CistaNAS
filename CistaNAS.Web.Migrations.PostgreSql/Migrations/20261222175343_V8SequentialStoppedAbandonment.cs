using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8SequentialStoppedAbandonment : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AbandonedCatalogRevision",
                table: "V8SequentialAdmissions",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "AbandonedPriorRevision",
                table: "V8SequentialAdmissions",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8SequentialAdmissions_Abandonment",
                table: "V8SequentialAdmissions",
                sql: "(\"AbandonedCatalogRevision\" IS NULL AND \"AbandonedPriorRevision\" IS NULL) OR (\"AbandonedCatalogRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" IS NOT NULL AND \"AbandonedPriorRevision\" >= 0 AND \"AbandonedPriorRevision\" <= \"AbandonedCatalogRevision\" AND \"ReadyCommitSha256\" IS NULL)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8SequentialAdmissions_Abandonment",
                table: "V8SequentialAdmissions");

            migrationBuilder.DropColumn(
                name: "AbandonedCatalogRevision",
                table: "V8SequentialAdmissions");

            migrationBuilder.DropColumn(
                name: "AbandonedPriorRevision",
                table: "V8SequentialAdmissions");
        }
    }
}
