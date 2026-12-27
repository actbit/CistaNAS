using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class V8OwnerVolumeCreationProof : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8OwnerVolumeCreationProofs",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    Proof = table.Column<byte[]>(type: "bytea", maxLength: 8192, nullable: false)
                },
                constraints: table => table.PrimaryKey("PK_V8OwnerVolumeCreationProofs", x => new { x.DeploymentId, x.VolumeId }));
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Refuse rollback if any durable signed owner creation would be lost.
            migrationBuilder.Sql("CREATE TABLE V8OwnerCreationRollbackGuard (Guard INTEGER NOT NULL CHECK (Guard = 0));");
            migrationBuilder.Sql("INSERT INTO V8OwnerCreationRollbackGuard SELECT COUNT(*) FROM \"V8OwnerVolumeCreationProofs\";");
            migrationBuilder.Sql("DROP TABLE V8OwnerCreationRollbackGuard;");
            migrationBuilder.DropTable(name: "V8OwnerVolumeCreationProofs");
        }
    }
}
