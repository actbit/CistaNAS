using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8RetainedRenameReceiptAuthority : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8NamespaceNodes_DeploymentId_Vol~",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.DropIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.AddForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8VolumeAuthorities_DeploymentId_~",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId" },
                principalTable: "V8VolumeAuthorities",
                principalColumns: new[] { "DeploymentId", "VolumeId" },
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // The legacy live-node FK cannot represent retained terminal history.
            migrationBuilder.Sql("""
                DO $$ BEGIN
                    IF EXISTS (SELECT 1 FROM "V8DeltaDrafts") OR EXISTS (SELECT 1 FROM "V8DeltaDraftChunks") THEN
                        RAISE EXCEPTION 'Unfinished V8 differential draft prevents downgrade';
                    END IF;
                    IF EXISTS (SELECT 1 FROM "V8NamespaceRenameReceipts" r
                        WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n
                            WHERE n."DeploymentId" = r."DeploymentId" AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId")) THEN
                        RAISE EXCEPTION 'Retained V8 terminal rename receipt prevents downgrade';
                    END IF;
                END $$;
                """);
            migrationBuilder.DropForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8VolumeAuthorities_DeploymentId_~",
                table: "V8NamespaceRenameReceipts");

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "NodeId" });

            migrationBuilder.AddForeignKey(
                name: "FK_V8NamespaceRenameReceipts_V8NamespaceNodes_DeploymentId_Vol~",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                principalTable: "V8NamespaceNodes",
                principalColumns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                onDelete: ReferentialAction.Restrict);
        }
    }
}
