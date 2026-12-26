using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8InitialOverlayDrafts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(name: "InitialOverlayDraftId", table: "V8SequentialAdmissions",
                type: "TEXT", nullable: true);

            migrationBuilder.CreateTable(
                name: "V8InitialOverlayDrafts",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    DraftId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FormatVersion = table.Column<int>(type: "INTEGER", nullable: false),
                    KeyEpoch = table.Column<int>(type: "INTEGER", nullable: false),
                    MaxPlainLength = table.Column<long>(type: "INTEGER", nullable: false),
                    MaxCandidates = table.Column<int>(type: "INTEGER", nullable: false),
                    ReservedCiphertextBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    FrozenPlaintextLength = table.Column<long>(type: "INTEGER", nullable: true),
                    Completed = table.Column<bool>(type: "INTEGER", nullable: false),
                    OwnerId = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    OwnerFingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    InitialAuthenticatedName = table.Column<byte[]>(type: "BLOB", maxLength: 8192, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8InitialOverlayDrafts", x => new { x.DeploymentId, x.VolumeId, x.FileId });
                    table.CheckConstraint("CK_V8InitialOverlayDrafts_Binding", "\"DraftId\" <> \"SaveId\" AND length(\"OwnerFingerprint\") = 64 AND length(\"InitialAuthenticatedName\") BETWEEN 1 AND 8192");
                    table.CheckConstraint("CK_V8InitialOverlayDrafts_Frozen", "(\"FrozenPlaintextLength\" IS NULL AND NOT \"Completed\") OR (\"FrozenPlaintextLength\" IS NOT NULL AND \"FrozenPlaintextLength\" BETWEEN 0 AND \"MaxPlainLength\")");
                    table.CheckConstraint("CK_V8InitialOverlayDrafts_Geometry", "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"MaxPlainLength\" BETWEEN 1 AND 68719476736 AND \"MaxCandidates\" BETWEEN 1 AND 128 AND \"ReservedCiphertextBytes\" > 0");
                    table.ForeignKey(
                        name: "FK_V8InitialOverlayDrafts_V8VolumeAuthorities_DeploymentId_VolumeId",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8InitialOverlayCandidates",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    VolumeId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    CandidateId = table.Column<Guid>(type: "TEXT", nullable: false),
                    DraftId = table.Column<Guid>(type: "TEXT", nullable: false),
                    SaveId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Ordinal = table.Column<int>(type: "INTEGER", nullable: false),
                    CiphertextLength = table.Column<int>(type: "INTEGER", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8InitialOverlayCandidates", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.CandidateId });
                    table.CheckConstraint("CK_V8InitialOverlayCandidates_Binding", "\"CandidateId\" <> \"DraftId\" AND \"CandidateId\" <> \"SaveId\" AND \"DraftId\" <> \"SaveId\"");
                    table.CheckConstraint("CK_V8InitialOverlayCandidates_Geometry", "\"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604 AND length(\"CiphertextSha256\") = 32");
                    table.ForeignKey(
                        name: "FK_V8InitialOverlayCandidates_V8InitialOverlayDrafts_DeploymentId_VolumeId_FileId",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId },
                        principalTable: "V8InitialOverlayDrafts",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8InitialOverlayDrafts_DeploymentId_VolumeId_Completed",
                table: "V8InitialOverlayDrafts",
                columns: new[] { "DeploymentId", "VolumeId", "Completed" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8InitialOverlayDraftRollbackGuard (value INTEGER NOT NULL CHECK(value = 0));
                INSERT INTO V8InitialOverlayDraftRollbackGuard SELECT COUNT(*) FROM "V8InitialOverlayDrafts";
                INSERT INTO V8InitialOverlayDraftRollbackGuard SELECT COUNT(*) FROM "V8InitialOverlayCandidates";
                INSERT INTO V8InitialOverlayDraftRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions" WHERE "InitialOverlayDraftId" IS NOT NULL;
                DROP TABLE V8InitialOverlayDraftRollbackGuard;
                """);
            migrationBuilder.DropTable(
                name: "V8InitialOverlayCandidates");

            migrationBuilder.DropTable(
                name: "V8InitialOverlayDrafts");
            migrationBuilder.DropColumn(name: "InitialOverlayDraftId", table: "V8SequentialAdmissions");
        }
    }
}
