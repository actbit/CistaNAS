using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8DifferentialManifest : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8DeltaAdmissions",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    OwnerId = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    FormatVersion = table.Column<int>(type: "INTEGER", nullable: false),
                    KeyEpoch = table.Column<int>(type: "INTEGER", nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "INTEGER", nullable: false),
                    PlaintextLength = table.Column<long>(type: "INTEGER", nullable: false),
                    ChunkBytes = table.Column<int>(type: "INTEGER", nullable: false),
                    ReservedCiphertextBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    BaselineSaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    BaselineEncryptedMetadata = table.Column<byte[]>(type: "BLOB", maxLength: 4096, nullable: false),
                    BaselineOwnerProofSignature = table.Column<byte[]>(type: "BLOB", maxLength: 3309, nullable: false),
                    DekFormat = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    EncodedDek = table.Column<byte[]>(type: "BLOB", maxLength: 128, nullable: false),
                    EncryptedMetadata = table.Column<byte[]>(type: "BLOB", maxLength: 4096, nullable: false),
                    OwnerProofSignature = table.Column<byte[]>(type: "BLOB", maxLength: 3309, nullable: false),
                    IntentSha256 = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false),
                    Committed = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaAdmissions", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId });
                    table.CheckConstraint("CK_V8DeltaAdmissions_Bounds", "\"PlaintextLength\" BETWEEN 0 AND 33554432 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
                    table.CheckConstraint("CK_V8DeltaAdmissions_DigestLength", "length(\"IntentSha256\") = 32");
                    table.CheckConstraint("CK_V8DeltaAdmissions_V1", "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" = 2");
                    table.ForeignKey(
                        name: "FK_V8DeltaAdmissions_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8DeltaChunks",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Ordinal = table.Column<int>(type: "INTEGER", nullable: false),
                    Revision = table.Column<int>(type: "INTEGER", nullable: false),
                    OriginKind = table.Column<int>(type: "INTEGER", nullable: false),
                    OriginSaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    CiphertextLength = table.Column<int>(type: "INTEGER", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaChunks", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId, x.Ordinal });
                    table.CheckConstraint("CK_V8DeltaChunks_Bounds", "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 1 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");
                    table.CheckConstraint("CK_V8DeltaChunks_Origin", "(\"OriginKind\" = 1 AND \"Revision\" = 0 AND \"OriginSaveId\" <> \"SaveId\") OR (\"OriginKind\" = 2 AND \"OriginSaveId\" = \"SaveId\")");
                    table.ForeignKey(
                        name: "FK_V8DeltaChunks_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_SaveId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId },
                        principalTable: "V8DeltaAdmissions",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId", "SaveId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGeneration",
                table: "V8DeltaAdmissions",
                columns: new[] { "DeploymentId", "VolumeId", "FileId", "ExpectedGeneration" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8DeltaChunks");

            migrationBuilder.DropTable(
                name: "V8DeltaAdmissions");
        }
    }
}
