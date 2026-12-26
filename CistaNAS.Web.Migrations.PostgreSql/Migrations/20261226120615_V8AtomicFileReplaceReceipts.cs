using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8AtomicFileReplaceReceipts : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(name: "ReplacementSignature", table: "V8NamespaceRenameReceipts",
                type: "bytea", maxLength: 3309, nullable: true);
            migrationBuilder.AddColumn<Guid>(name: "ReplacementMoveOperationId", table: "V8NamespaceFileTombstones",
                type: "uuid", nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Never discard a signed compound receipt during downgrade.
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8AtomicFileReplaceRollbackGuard (value INTEGER NOT NULL CHECK(value = 0));
                INSERT INTO V8AtomicFileReplaceRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" WHERE "ReplacementSignature" IS NOT NULL;
                INSERT INTO V8AtomicFileReplaceRollbackGuard SELECT COUNT(*) FROM "V8NamespaceFileTombstones" WHERE "ReplacementMoveOperationId" IS NOT NULL;
                DROP TABLE V8AtomicFileReplaceRollbackGuard;
                """);
            migrationBuilder.DropColumn(name: "ReplacementSignature", table: "V8NamespaceRenameReceipts");
            migrationBuilder.DropColumn(name: "ReplacementMoveOperationId", table: "V8NamespaceFileTombstones");
        }
    }
}
