using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8DormantStageCatalog : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8FileDescriptors",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    Generation = table.Column<long>(type: "bigint", nullable: false),
                    EncryptedMetadata = table.Column<byte[]>(type: "bytea", maxLength: 65536, nullable: false),
                    DekFormat = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    EncodedDek = table.Column<byte[]>(type: "bytea", maxLength: 128, nullable: false),
                    ObjectManifest = table.Column<byte[]>(type: "bytea", maxLength: 1024, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8FileDescriptors", x => new { x.DeploymentId, x.VolumeId, x.FileId });
                    table.ForeignKey(
                        name: "FK_V8FileDescriptors_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8SaveOperationReceipts",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "bigint", nullable: false),
                    IntentSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false),
                    CompletedGeneration = table.Column<long>(type: "bigint", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SaveOperationReceipts", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId });
                    table.ForeignKey(
                        name: "FK_V8SaveOperationReceipts_V8VolumeAuthorities_DeploymentId_Vo~",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8FileDescriptors");

            migrationBuilder.DropTable(
                name: "V8SaveOperationReceipts");
        }
    }
}
