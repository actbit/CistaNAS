using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8NamespaceRenameReceipts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8NamespaceRenameReceipts",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    KeyEpoch = table.Column<int>(type: "INTEGER", nullable: false),
                    OperationId = table.Column<Guid>(type: "TEXT", nullable: false),
                    NodeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    NodeRevision = table.Column<long>(type: "INTEGER", nullable: false),
                    ObservedContentGeneration = table.Column<long>(type: "INTEGER", nullable: false),
                    CatalogRevision = table.Column<long>(type: "INTEGER", nullable: false),
                    PreviousAuthenticatedName = table.Column<byte[]>(type: "BLOB", maxLength: 8192, nullable: false),
                    NewAuthenticatedName = table.Column<byte[]>(type: "BLOB", maxLength: 8192, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8NamespaceRenameReceipts", x => new { x.DeploymentId, x.VolumeId, x.KeyEpoch, x.OperationId });
                    table.CheckConstraint("CK_V8NamespaceRenameReceipts_Coordinates", "\"KeyEpoch\" >= 1 AND \"NodeRevision\" >= 2 AND \"ObservedContentGeneration\" >= 1 AND \"CatalogRevision\" >= 2");
                    table.CheckConstraint("CK_V8NamespaceRenameReceipts_Operation", "\"OperationId\" <> '00000000-0000-0000-0000-000000000000'");
                    table.ForeignKey(
                        name: "FK_V8NamespaceRenameReceipts_V8NamespaceNodes_DeploymentId_VolumeId_NodeId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.NodeId },
                        principalTable: "V8NamespaceNodes",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_KeyEpoch_CatalogRevision",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "CatalogRevision" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_KeyEpoch_NodeId_NodeRevision",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "NodeId", "NodeRevision" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceRenameReceipts_DeploymentId_VolumeId_NodeId",
                table: "V8NamespaceRenameReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "NodeId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8NamespaceRenameReceipts");
        }
    }
}
