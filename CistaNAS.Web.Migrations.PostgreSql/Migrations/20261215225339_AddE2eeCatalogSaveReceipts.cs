using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class AddE2eeCatalogSaveReceipts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "E2eeCatalogSaveReceipts",
                columns: table => new
                {
                    ImportId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    OperationId = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    EntryId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "bigint", nullable: false),
                    CommittedGeneration = table.Column<long>(type: "bigint", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_E2eeCatalogSaveReceipts", x => new { x.ImportId, x.OperationId });
                    table.ForeignKey(
                        name: "FK_E2eeCatalogSaveReceipts_E2eeCatalogImports_ImportId",
                        column: x => x.ImportId,
                        principalTable: "E2eeCatalogImports",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "E2eeCatalogSaveReceipts");
        }
    }
}
