using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8LocalWriterAdmission : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8LocalWriterAdmissions",
                columns: table => new
                {
                    Key = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    Revision = table.Column<Guid>(type: "uuid", nullable: false),
                    StorageIdentitySha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    VerifiedOwnerSetSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    VerifiedCutSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    WriterId = table.Column<Guid>(type: "uuid", nullable: true)
                },
                constraints: table => table.PrimaryKey("PK_V8LocalWriterAdmissions", x => x.Key));
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Never silently drop a durable prepared/active writer claim on rollback.
            migrationBuilder.Sql("CREATE TABLE V8LocalWriterRollbackGuard (Guard INTEGER NOT NULL CHECK (Guard = 0));");
            migrationBuilder.Sql("INSERT INTO V8LocalWriterRollbackGuard SELECT COUNT(*) FROM \"V8LocalWriterAdmissions\";");
            migrationBuilder.Sql("DROP TABLE V8LocalWriterRollbackGuard;");
            migrationBuilder.DropTable(name: "V8LocalWriterAdmissions");
        }
    }
}
