using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8DifferentialOverlayPages : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8DeltaOverlayPages",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    CandidateId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    BaselineSaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    FormatVersion = table.Column<int>(type: "integer", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    ExpectedGeneration = table.Column<long>(type: "bigint", nullable: false),
                    Ordinal = table.Column<int>(type: "integer", nullable: false),
                    CiphertextLength = table.Column<int>(type: "integer", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    OwnerFingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Completed = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DeltaOverlayPages", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.CandidateId });
                    table.CheckConstraint("CK_V8DeltaOverlayPages_Binding", "length(\"CiphertextSha256\") = 32 AND length(\"OwnerFingerprint\") = 64 AND \"SaveId\" <> \"BaselineSaveId\" AND \"CandidateId\" <> \"SaveId\" AND \"CandidateId\" <> \"BaselineSaveId\"");
                    table.CheckConstraint("CK_V8DeltaOverlayPages_Geometry", "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33 AND \"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604");
                    table.ForeignKey(
                        name: "FK_V8DeltaOverlayPages_V8VolumeAuthorities_DeploymentId_Volume~",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8DeltaOverlayPages_DeploymentId_VolumeId_FileId_Completed_~",
                table: "V8DeltaOverlayPages",
                columns: new[] { "DeploymentId", "VolumeId", "FileId", "Completed", "SaveId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8OverlayRollbackGuard (Value INTEGER NOT NULL CHECK (Value = 0));
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8DeltaOverlayPages";
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions"
                WHERE "ExpectedPlaintextLength" > 16777216 OR "ReservedCiphertextBytes" > 16777680;
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8SequentialOrdinals" WHERE "Ordinal" > 15;
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8DeltaAdmissions" WHERE "PlaintextLength" > 33554432;
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8DeltaChunks" WHERE "Ordinal" > 31;
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8DeltaDrafts";
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8DeltaDraftChunks";
                INSERT INTO V8OverlayRollbackGuard SELECT COUNT(*) FROM "V8NamespaceRenameReceipts" r
                WHERE NOT EXISTS (SELECT 1 FROM "V8NamespaceNodes" n WHERE n."DeploymentId" = r."DeploymentId"
                    AND n."VolumeId" = r."VolumeId" AND n."NodeId" = r."NodeId");
                DROP TABLE V8OverlayRollbackGuard;
                """);
            migrationBuilder.DropTable(
                name: "V8DeltaOverlayPages");
        }
    }
}
