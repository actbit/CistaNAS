using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8SigningIdentityEnrollment : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8SigningIdentities",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "TEXT", nullable: false),
                    UserId = table.Column<string>(type: "TEXT", nullable: false),
                    DerivationVersion = table.Column<int>(type: "INTEGER", nullable: false),
                    Salt = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false),
                    SigningPublicKey = table.Column<byte[]>(type: "BLOB", maxLength: 1952, nullable: false),
                    Fingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    EnrollmentSignature = table.Column<byte[]>(type: "BLOB", maxLength: 3309, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SigningIdentities", x => new { x.DeploymentId, x.UserId });
                    table.ForeignKey(
                        name: "FK_V8SigningIdentities_Users_UserId",
                        column: x => x.UserId,
                        principalTable: "Users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8SigningIdentities_UserId",
                table: "V8SigningIdentities",
                column: "UserId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8SigningIdentities");
        }
    }
}
