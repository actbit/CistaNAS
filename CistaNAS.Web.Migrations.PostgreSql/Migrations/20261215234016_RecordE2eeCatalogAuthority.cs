using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class RecordE2eeCatalogAuthority : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AuthorityBaselineRevision",
                table: "E2eeCatalogImports",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "AuthorityEpoch",
                table: "E2eeCatalogImports",
                type: "uuid",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AuthorityBaselineRevision",
                table: "E2eeCatalogImports");

            migrationBuilder.DropColumn(
                name: "AuthorityEpoch",
                table: "E2eeCatalogImports");
        }
    }
}
