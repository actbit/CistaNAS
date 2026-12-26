using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8DifferentialDraftReservation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8DeltaDrafts",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FormatVersion = table.Column<int>(type: "INTEGER", nullable: false),
                    KeyEpoch = table.Column<int>(type: "INTEGER", nullable: false),
                    OwnerId = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    OwnerFingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "INTEGER", nullable: false),
                    BaselineSaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    PlaintextLength = table.Column<long>(type: "INTEGER", nullable: false),
                    ChunkBytes = table.Column<int>(type: "INTEGER", nullable: false),
                    ReservedCiphertextBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    PlanSha256 = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaDrafts", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId });
                    table.CheckConstraint("CK_V8DeltaDrafts_Bounds", "\"PlaintextLength\" BETWEEN 0 AND 33554432 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 16777680");
                    table.CheckConstraint("CK_V8DeltaDrafts_DigestLength", "length(\"PlanSha256\") = 32 AND length(\"OwnerFingerprint\") = 64");
                    table.CheckConstraint("CK_V8DeltaDrafts_V1", "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33");
                    table.ForeignKey(
                        name: "FK_V8DeltaDrafts_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8DeltaDraftChunks",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Ordinal = table.Column<int>(type: "INTEGER", nullable: false),
                    Revision = table.Column<int>(type: "INTEGER", nullable: false),
                    CiphertextLength = table.Column<int>(type: "INTEGER", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaDraftChunks", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId, x.Ordinal });
                    table.CheckConstraint("CK_V8DeltaDraftChunks_Bounds", "\"Ordinal\" BETWEEN 0 AND 31 AND \"Revision\" BETWEEN 0 AND 32 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");
                    table.CheckConstraint("CK_V8DeltaDraftChunks_Declaration", "\"CiphertextSha256\" IS NULL OR length(\"CiphertextSha256\") = 32");
                    table.ForeignKey(
                        name: "FK_V8DeltaDraftChunks_V8DeltaDrafts_DeploymentId_VolumeId_FileId_SaveId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId },
                        principalTable: "V8DeltaDrafts",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId", "SaveId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaDrafts_DeploymentId_VolumeId_FileId",
                table: "V8DeltaDrafts",
                columns: new[] { "DeploymentId", "VolumeId", "FileId" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Fail closed rather than discard durable ciphertext declarations.
            migrationBuilder.Sql("CREATE TEMP TABLE V8DraftRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));");
            migrationBuilder.Sql("INSERT INTO V8DraftRollbackGuard SELECT COUNT(*) FROM \"V8DeltaDrafts\";");
            migrationBuilder.Sql("INSERT INTO V8DraftRollbackGuard SELECT COUNT(*) FROM \"V8DeltaDraftChunks\";");
            migrationBuilder.Sql("DROP TABLE V8DraftRollbackGuard;");
            migrationBuilder.DropTable(
                name: "V8DeltaDraftChunks");

            migrationBuilder.DropTable(
                name: "V8DeltaDrafts");
        }
    }
}
