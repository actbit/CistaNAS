using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8RetainedInitialStreamProof : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(name: "InitialCommittedCompact", table: "V8SequentialAdmissions",
                type: "bytea", maxLength: 131072, nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8InitialStreamProofRollbackGuard (value INTEGER NOT NULL CHECK(value = 0));
                INSERT INTO V8InitialStreamProofRollbackGuard SELECT COUNT(*) FROM "V8SequentialAdmissions" WHERE "InitialCommittedCompact" IS NOT NULL;
                DROP TABLE V8InitialStreamProofRollbackGuard;
                """);
            migrationBuilder.DropColumn(name: "InitialCommittedCompact", table: "V8SequentialAdmissions");
        }
    }
}
