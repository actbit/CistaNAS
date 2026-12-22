using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8SequentialAdmissions : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8SequentialAdmissions",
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
                    ExpectedPlaintextLength = table.Column<long>(type: "bigint", nullable: false),
                    ReservedCiphertextBytes = table.Column<long>(type: "bigint", nullable: false),
                    ReadyCommitSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SequentialAdmissions", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId });
                    table.CheckConstraint("CK_V8SequentialAdmissions_Length", "\"ExpectedPlaintextLength\" BETWEEN 0 AND 16777216 AND \"ReservedCiphertextBytes\" BETWEEN 44 AND 16777680");
                    table.CheckConstraint("CK_V8SequentialAdmissions_Scope", "\"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" >= 0");
                    table.CheckConstraint("CK_V8SequentialAdmissions_Version", "\"FormatVersion\" = 1");
                    table.ForeignKey(
                        name: "FK_V8SequentialAdmissions_V8VolumeAuthorities_DeploymentId_Vol~",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "V8SequentialOrdinals",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SaveId = table.Column<Guid>(type: "uuid", nullable: false),
                    Ordinal = table.Column<int>(type: "integer", nullable: false),
                    CiphertextLength = table.Column<int>(type: "integer", nullable: false),
                    CiphertextSha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SequentialOrdinals", x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId, x.Ordinal });
                    table.CheckConstraint("CK_V8SequentialOrdinals_Bounds", "\"Ordinal\" BETWEEN 0 AND 15 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");
                    table.ForeignKey(
                        name: "FK_V8SequentialOrdinals_V8SequentialAdmissions_DeploymentId_Vo~",
                        columns: x => new { x.DeploymentId, x.VolumeId, x.FileId, x.SaveId },
                        principalTable: "V8SequentialAdmissions",
                        principalColumns: new[] { "DeploymentId", "VolumeId", "FileId", "SaveId" },
                        onDelete: ReferentialAction.Restrict);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8SequentialOrdinals");

            migrationBuilder.DropTable(
                name: "V8SequentialAdmissions");
        }
    }
}
