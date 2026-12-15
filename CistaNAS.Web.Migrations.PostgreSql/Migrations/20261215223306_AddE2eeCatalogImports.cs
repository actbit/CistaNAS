using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class AddE2eeCatalogImports : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "E2eeCatalogImports",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    CatalogRevision = table.Column<long>(type: "bigint", nullable: false),
                    SourceSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_E2eeCatalogImports", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "E2eeCatalogImportedEntries",
                columns: table => new
                {
                    ImportId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    EntryId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    IsDirectory = table.Column<bool>(type: "boolean", nullable: false),
                    ContentGeneration = table.Column<long>(type: "bigint", nullable: false),
                    Metadata = table.Column<byte[]>(type: "bytea", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_E2eeCatalogImportedEntries", x => new { x.ImportId, x.IsDirectory, x.EntryId });
                    table.ForeignKey(
                        name: "FK_E2eeCatalogImportedEntries_E2eeCatalogImports_ImportId",
                        column: x => x.ImportId,
                        principalTable: "E2eeCatalogImports",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "E2eeCatalogImportedChunks",
                columns: table => new
                {
                    ImportId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    EntryId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    IsDirectory = table.Column<bool>(type: "boolean", nullable: false),
                    Index = table.Column<int>(type: "integer", nullable: false),
                    ObjectId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    CiphertextSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    EncryptedLength = table.Column<int>(type: "integer", nullable: false),
                    Revision = table.Column<int>(type: "integer", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_E2eeCatalogImportedChunks", x => new { x.ImportId, x.IsDirectory, x.EntryId, x.Index });
                    table.ForeignKey(
                        name: "FK_E2eeCatalogImportedChunks_E2eeCatalogImportedEntries_Import~",
                        columns: x => new { x.ImportId, x.IsDirectory, x.EntryId },
                        principalTable: "E2eeCatalogImportedEntries",
                        principalColumns: new[] { "ImportId", "IsDirectory", "EntryId" },
                        onDelete: ReferentialAction.Cascade);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "E2eeCatalogImportedChunks");

            migrationBuilder.DropTable(
                name: "E2eeCatalogImportedEntries");

            migrationBuilder.DropTable(
                name: "E2eeCatalogImports");
        }
    }
}
