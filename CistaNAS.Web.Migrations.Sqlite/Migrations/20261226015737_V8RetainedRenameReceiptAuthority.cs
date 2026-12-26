using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8RetainedRenameReceiptAuthority : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8NamespaceNodes_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.DropIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.AddForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8VolumeAuthorities_DeploymentId_VolumeId",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId" },
                principalTable: "V8VolumeAuthorities",
                principalColumns: new[] { "DeploymentId", "VolumeId" },
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // The legacy FK cannot represent a terminally removed renamed file.
            // Fail before the table rebuild rather than discard signed history.
            migrationBuilder.Sql("CREATE TEMP TABLE V8RenameRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));");
            // An earlier migration already forbids removing draft bindings.
            // Refuse at this first downgrade step too so failure cannot leave
            // a partially downgraded live schema with pending drafts.
            migrationBuilder.Sql("INSERT INTO V8RenameRollbackGuard SELECT COUNT(*) FROM \"V8DeltaDrafts\";");
            migrationBuilder.Sql("INSERT INTO V8RenameRollbackGuard SELECT COUNT(*) FROM \"V8DeltaDraftChunks\";");
            migrationBuilder.Sql("""
                INSERT INTO V8RenameRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n
                    WHERE n."DeploymentId" = r."DeploymentId" AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                """);
            migrationBuilder.Sql("DROP TABLE V8RenameRollbackGuard;");
            migrationBuilder.DropForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8VolumeAuthorities_DeploymentId_VolumeId",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "NodeId" });

            migrationBuilder.AddForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8NamespaceNodes_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                principalTable: "V8NamespaceNodes",
                principalColumns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                onDelete: ReferentialAction.Restrict);
        }
    }
}
