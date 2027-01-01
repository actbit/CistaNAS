using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8ReceiverSlotPolicyHistory : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Add without backfilling. A legacy grant may only be bound later
            // after the exact signed current policy and attachment verify.
            migrationBuilder.AddColumn<int>(name: "PolicyGeneration", table: "V8SlotVolumes",
                type: "integer", nullable: true);
            migrationBuilder.CreateTable(
                name: "V8SlotPolicyHistory",
                columns: table => new
                {
                    SlotId = table.Column<Guid>(type: "uuid", nullable: false),
                    PolicyGeneration = table.Column<int>(type: "integer", nullable: false),
                    PolicySha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false),
                    Registration = table.Column<byte[]>(type: "bytea", maxLength: 393216, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SlotPolicyHistory", x => new { x.SlotId, x.PolicyGeneration });
                    table.ForeignKey("FK_V8SlotPolicyHistory_V8ReceiverSlots_SlotId", x => x.SlotId,
                        "V8ReceiverSlots", "SlotId", onDelete: ReferentialAction.Restrict);
                });
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Only empty, unused history can be downgraded, never silently
            // discard signed retained policy or an explicit grant binding.
            migrationBuilder.Sql("CREATE TABLE V8SlotPolicyHistoryRollbackGuard (Guard INTEGER NOT NULL CHECK (Guard = 0));");
            migrationBuilder.Sql("INSERT INTO V8SlotPolicyHistoryRollbackGuard SELECT (SELECT COUNT(*) FROM \"V8SlotPolicyHistory\") + (SELECT COUNT(*) FROM \"V8SlotVolumes\" WHERE \"PolicyGeneration\" IS NOT NULL);");
            migrationBuilder.Sql("DROP TABLE V8SlotPolicyHistoryRollbackGuard;");
            migrationBuilder.DropTable(name: "V8SlotPolicyHistory");
            migrationBuilder.DropColumn(name: "PolicyGeneration", table: "V8SlotVolumes");
        }
    }
}
