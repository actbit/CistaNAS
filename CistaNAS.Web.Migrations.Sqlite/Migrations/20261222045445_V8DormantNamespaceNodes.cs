using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8DormantNamespaceNodes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8NamespaceNodes",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    NodeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    ParentNodeId = table.Column<Guid>(type: "TEXT", nullable: true),
                    ParentCollisionKey = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: true),
                    KeyEpoch = table.Column<int>(type: "INTEGER", nullable: false),
                    NodeRevision = table.Column<long>(type: "INTEGER", nullable: false),
                    NameLookupToken = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    EncryptedName = table.Column<byte[]>(type: "BLOB", maxLength: 1024, nullable: false),
                    OwnerNameSignature = table.Column<byte[]>(type: "BLOB", maxLength: 3309, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8NamespaceNodes", x => new { x.DeploymentId, x.VolumeId, x.NodeId });
                    table.CheckConstraint("CK_V8NamespaceNodes_KeyEpoch", "\"KeyEpoch\" >= 1");
                    table.CheckConstraint("CK_V8NamespaceNodes_NodeRevision", "\"NodeRevision\" >= 1");
                    table.CheckConstraint("CK_V8NamespaceNodes_NonemptyNodeId", "\"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
                    table.CheckConstraint("CK_V8NamespaceNodes_NotItsOwnParent", "\"ParentNodeId\" IS NULL OR \"ParentNodeId\" <> \"NodeId\"");
                    table.CheckConstraint("CK_V8NamespaceNodes_ParentCollisionKey", "\"ParentCollisionKey\" = COALESCE(\"ParentNodeId\", '00000000-0000-0000-0000-000000000000')");
                    table.ForeignKey(
                        name: "FK_V8NamespaceNodes_V8FileDescriptors_DeploymentId_VolumeId_FileId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId },
                        principalTable: "V8FileDescriptors",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId" },
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_V8NamespaceNodes_V8NamespaceNodes_DeploymentId_VolumeId_ParentNodeId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.ParentNodeId },
                        principalTable: "V8NamespaceNodes",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "NodeId" },
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_V8NamespaceNodes_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceNodes_DeploymentId_VolumeId_FileId",
                table: "V8NamespaceNodes",
                columns: new[] { "DeploymentId", "VolumeId", "FileId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceNodes_DeploymentId_VolumeId_ParentCollisionKey_NameLookupToken",
                table: "V8NamespaceNodes",
                columns: new[] { "DeploymentId", "VolumeId", "ParentCollisionKey", "NameLookupToken" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceNodes_DeploymentId_VolumeId_ParentNodeId",
                table: "V8NamespaceNodes",
                columns: new[] { "DeploymentId", "VolumeId", "ParentNodeId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8NamespaceNodes");
        }
    }
}
