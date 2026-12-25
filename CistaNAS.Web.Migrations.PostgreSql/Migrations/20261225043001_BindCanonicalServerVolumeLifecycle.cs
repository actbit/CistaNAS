using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    public partial class BindCanonicalServerVolumeLifecycle : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "LifecycleState",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "character varying(24)",
                maxLength: 24,
                nullable: false,
                defaultValue: "unbound");
            migrationBuilder.AddColumn<string>(
                name: "OwnerAccountId",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);
            migrationBuilder.AddColumn<Guid>(
                name: "Revision",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "uuid",
                nullable: false,
                defaultValue: Guid.Empty);
            migrationBuilder.AddColumn<string>(
                name: "VolumeName",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn("LifecycleState", "ServerVolumePasswordWrapImportMarkers");
            migrationBuilder.DropColumn("OwnerAccountId", "ServerVolumePasswordWrapImportMarkers");
            migrationBuilder.DropColumn("Revision", "ServerVolumePasswordWrapImportMarkers");
            migrationBuilder.DropColumn("VolumeName", "ServerVolumePasswordWrapImportMarkers");
        }
    }
}
