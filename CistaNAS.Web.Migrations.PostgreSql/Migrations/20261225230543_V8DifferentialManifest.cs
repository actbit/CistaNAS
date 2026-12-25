using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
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
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    FormatVersion = table.Column<int>(type: "integer", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "bigint", nullable: false),
                    PlaintextLength = table.Column<long>(type: "bigint", nullable: false),
                    ChunkBytes = table.Column<int>(type: "integer", nullable: false),
                    ReservedCiphertextBytes = table.Column<long>(type: "bigint", nullable: false),
                    BaselineSaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    BaselineEncryptedMetadata = table.Column<byte[]>(type: "bytea", maxLength: 4096, nullable: false),
                    BaselineOwnerProofSignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: false),
                    DekFormat = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    EncodedDek = table.Column<byte[]>(type: "bytea", maxLength: 128, nullable: false),
                    EncryptedMetadata = table.Column<byte[]>(type: "bytea", maxLength: 4096, nullable: false),
                    OwnerProofSignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: false),
                    IntentSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false),
                    Committed = table.Column<bool>(type: "boolean", nullable: false)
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
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    Ordinal = table.Column<int>(type: "integer", nullable: false),
                    Revision = table.Column<int>(type: "integer", nullable: false),
                    OriginKind = table.Column<int>(type: "integer", nullable: false),
                    OriginSaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    CiphertextLength = table.Column<int>(type: "integer", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaChunks", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId, x.Ordinal });
                    table.CheckConstraint("CK_V8DeltaChunks_Bounds", "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 1 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");
                    table.CheckConstraint("CK_V8DeltaChunks_Origin", "(\"OriginKind\" = 1 AND \"Revision\" = 0 AND \"OriginSaveId\" <> \"SaveId\") OR (\"OriginKind\" = 2 AND \"OriginSaveId\" = \"SaveId\")");
                    table.ForeignKey(
                        name: "FK_V8DeltaChunks_V8DeltaAdmissions_DeploymentId_VolumeId_FileI~",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId },
                        principalTable: "V8DeltaAdmissions",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId", "SaveId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaAdmissions_DeploymentId_VolumeId_FileId_ExpectedGene~",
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
