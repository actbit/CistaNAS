using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8NamedInitialSequentialAdmission : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(name: "InitialAuthenticatedName", table: "V8SequentialAdmissions",
                type: "bytea", maxLength: 8192, nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8InitialStreamRollbackGuard (value INTEGER NOT NULL CHECK(value = 0));
                INSERT INTO V8InitialStreamRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions" WHERE "InitialAuthenticatedName" IS NOT NULL;
                DROP TABLE V8InitialStreamRollbackGuard;
                """);
            migrationBuilder.DropColumn(name: "InitialAuthenticatedName", table: "V8SequentialAdmissions");
        }
    }
}
