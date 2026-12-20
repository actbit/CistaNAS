using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8DurableUploadAdmission : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8UploadAdmissions",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "bigint", nullable: false),
                    ChunkCount = table.Column<int>(type: "integer", nullable: false),
                    ReservedBytes = table.Column<long>(type: "bigint", nullable: false),
                    ExpiresAtUnixMilliseconds = table.Column<long>(type: "bigint", nullable: false),
                    IsExpired = table.Column<bool>(type: "boolean", nullable: false),
                    ChunkLayout = table.Column<byte[]>(type: "bytea", maxLength: 16, nullable: false),
                    IntentSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8UploadAdmissions", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId });
                    table.CheckConstraint("CK_V8UploadAdmissions_Bounds", "\"ChunkCount\" BETWEEN 1 AND 4 AND \"ReservedBytes\" BETWEEN 1 AND 4194304 AND \"ExpectedGeneration\" >= 0");
                    table.ForeignKey(
                        name: "FK_V8UploadAdmissions_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8UploadOrdinals",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    Ordinal = table.Column<int>(type: "integer", nullable: false),
                    Length = table.Column<int>(type: "integer", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8UploadOrdinals", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId, x.Ordinal });
                    table.CheckConstraint("CK_V8UploadOrdinals_Bounds", "\"Ordinal\" BETWEEN 0 AND 3 AND \"Length\" BETWEEN 1 AND 1048576");
                    table.ForeignKey(
                        name: "FK_V8UploadOrdinals_V8UploadAdmissions_DeploymentId_VolumeId_F~",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId },
                        principalTable: "V8UploadAdmissions",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId", "SaveId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8UploadAdmissions_DeploymentId_VolumeId_IsExpired_ExpiresA~",
                table: "V8UploadAdmissions",
                columns: new[] { "DeploymentId", "VolumeId", "IsExpired", "ExpiresAtUnixMilliseconds" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8UploadOrdinals");

            migrationBuilder.DropTable(
                name: "V8UploadAdmissions");
        }
    }
}
