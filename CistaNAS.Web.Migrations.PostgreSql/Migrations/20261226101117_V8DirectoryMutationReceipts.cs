using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8DirectoryMutationReceipts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8DirectoryMutationReceipts",
                columns: table => new
                {
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    KeyEpoch = table.Column<int>(type: "integer", nullable: false),
                    OperationId = table.Column<Guid>(type: "uuid", nullable: false),
                    NodeId = table.Column<Guid>(type: "uuid", nullable: false),
                    NodeRevision = table.Column<long>(type: "bigint", nullable: false),
                    CatalogRevision = table.Column<long>(type: "bigint", nullable: false),
                    PreviousAuthenticatedName = table.Column<byte[]>(type: "bytea", maxLength: 8192, nullable: false),
                    NewAuthenticatedName = table.Column<byte[]>(type: "bytea", maxLength: 8192, nullable: true),
                    TerminalSignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8DirectoryMutationReceipts", x => new { x.DeploymentId, x.VolumeId, x.KeyEpoch, x.OperationId });
                    table.CheckConstraint("CK_V8DirectoryMutationReceipts_Coordinates", "\"KeyEpoch\" >= 1 AND \"NodeRevision\" >= 2 AND \"CatalogRevision\" >= 2");
                    table.CheckConstraint("CK_V8DirectoryMutationReceipts_OneProof", "(\"NewAuthenticatedName\" IS NOT NULL AND \"TerminalSignature\" IS NULL) OR (\"NewAuthenticatedName\" IS NULL AND \"TerminalSignature\" IS NOT NULL)");
                    table.CheckConstraint("CK_V8DirectoryMutationReceipts_Operation", "\"OperationId\" <> '00000000-0000-0000-0000-000000000000' AND \"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
                    table.ForeignKey(
                        name: "FK_V8DirectoryMutationReceipts_V8VolumeAuthorities_DeploymentI~",
                        columns: x => new { x.DeploymentId, x.VolumeId },
                        principalTable: "V8VolumeAuthorities",
                        principalColumns: new[] { "DeploymentId", "VolumeId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8DirectoryMutationReceipts_DeploymentId_VolumeId_KeyEpoch_~",
                table: "V8DirectoryMutationReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "CatalogRevision" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_V8DirectoryMutationReceipts_DeploymentId_VolumeId_KeyEpoch~1",
                table: "V8DirectoryMutationReceipts",
                columns: new[] { "DeploymentId", "VolumeId", "KeyEpoch", "NodeId", "NodeRevision" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // A post-mutation directory history cannot be represented by
            // the previous schema. Refuse downgrade before dropping receipts.
            migrationBuilder.Sql("""
                CREATE TEMP TABLE V8DirectoryMutationRollbackGuard (value INTEGER NOT NULL CHECK(value = 0));
                INSERT INTO V8DirectoryMutationRollbackGuard SELECT COUNT(*) FROM "V8DirectoryMutationReceipts";
                DROP TABLE V8DirectoryMutationRollbackGuard;
                """);
            migrationBuilder.DropTable(
                name: "V8DirectoryMutationReceipts");
        }
    }
}
