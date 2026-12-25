using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8NamespaceFileTombstones : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8NamespaceFileTombstones",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    NodeId = table.Column<Guid>(type: "uuid", nullable: false),
                    OperationId = table.Column<Guid>(type: "uuid", nullable: false),
                    ObservedContentGeneration = table.Column<long>(type: "bigint", nullable: false),
                    CatalogRevision = table.Column<long>(type: "bigint", nullable: false),
                    PreviousAuthenticatedName = table.Column<byte[]>(type: "bytea", maxLength: 8192, nullable: false),
                    OwnerUnlinkSignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8NamespaceFileTombstones", x => new { x.DeploymentId, x.VolumeId, x.FileId });
                    table.CheckConstraint("CK_V8NamespaceFileTombstones_Coordinates", "\"KeyEpoch\" >= 1 AND \"ObservedContentGeneration\" >= 1 AND \"CatalogRevision\" > \"ObservedContentGeneration\"");
                    table.CheckConstraint("CK_V8NamespaceFileTombstones_Identities", "\"OperationId\" <> '00000000-0000-0000-0000-000000000000' AND \"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
                    table.ForeignKey(
                        name: "FK_V8NamespaceFileTombstones_V8FileDescriptors_DeploymentId_Vo~",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId },
                        principalTable: "V8FileDescriptors",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceFileTombstones_DeploymentId_VolumeId_KeyEpoch_Ca~",
                table: "V8NamespaceFileTombstones",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "CatalogRevision" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8NamespaceFileTombstones_DeploymentId_VolumeId_KeyEpoch_Op~",
                table: "V8NamespaceFileTombstones",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "OperationId" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8NamespaceFileTombstones");
        }
    }
}
