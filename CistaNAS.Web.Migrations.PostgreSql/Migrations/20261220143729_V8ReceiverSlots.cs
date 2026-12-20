using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8ReceiverSlots : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "V8ReceiverSlots",
                columns: table => new
                {
                    SlotId = table.Column<Guid>(type: "uuid", nullable: false),
                    DeploymentId = table.Column<Guid>(type: "uuid", nullable: false),
                    PolicyGeneration = table.Column<int>(type: "integer", nullable: false),
                    PolicySignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: false),
                    RecipientId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    DerivationVersion = table.Column<int>(type: "integer", nullable: false),
                    Salt = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false),
                    PublicKey = table.Column<byte[]>(type: "bytea", maxLength: 32768, nullable: false),
                    PublicKeyFingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    MaxVolumes = table.Column<int>(type: "integer", nullable: false),
                    VolumeCount = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8ReceiverSlots", x => x.SlotId);
                });

            migrationBuilder.CreateTable(
                name: "V8SlotAllowedOwners",
                columns: table => new
                {
                    SlotId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    SigningFingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    EntrySignature = table.Column<byte[]>(type: "bytea", maxLength: 3309, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SlotAllowedOwners", x => new { x.SlotId, x.OwnerId });
                    table.ForeignKey(
                        name: "FK_V8SlotAllowedOwners_V8ReceiverSlots_SlotId",
                        column: x => x.SlotId,
                        principalTable: "V8ReceiverSlots",
                        principalColumn: "SlotId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "V8SlotVolumes",
                columns: table => new
                {
                    SlotId = table.Column<Guid>(type: "uuid", nullable: false),
                    VolumeId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    Epoch = table.Column<int>(type: "integer", nullable: false),
                    SignedEnvelope = table.Column<byte[]>(type: "bytea", maxLength: 65536, nullable: true),
                    IsRevoked = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_V8SlotVolumes", x => new { x.SlotId, x.VolumeId });
                    table.ForeignKey(
                        name: "FK_V8SlotVolumes_V8ReceiverSlots_SlotId",
                        column: x => x.SlotId,
                        principalTable: "V8ReceiverSlots",
                        principalColumn: "SlotId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_V8ReceiverSlots_RecipientId",
                table: "V8ReceiverSlots",
                column: "RecipientId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "V8SlotAllowedOwners");

            migrationBuilder.DropTable(
                name: "V8SlotVolumes");

            migrationBuilder.DropTable(
                name: "V8ReceiverSlots");
        }
    }
}
