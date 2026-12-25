using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class TrackCanonicalDatabaseWriterAdmission : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ServerVolumeCanonicalDeployments",
                columns: table => new
                {
                    Key = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    Revision = table.Column<Guid>(type: "uuid", nullable: false),
                    StorageIdentitySha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    VerifiedAuthoritySha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    VerifiedObjectSetSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    WriterId = table.Column<Guid>(type: "uuid", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ServerVolumeCanonicalDeployments", x => x.Key);
                });
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "ServerVolumeCanonicalDeployments");
        }
    }
}
