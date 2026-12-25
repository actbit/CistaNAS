using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    public partial class BindCanonicalServerVolumeLifecycle : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "LifecycleState",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "TEXT",
                maxLength: 24,
                nullable: false,
                defaultValue: "unbound");
            migrationBuilder.AddColumn<string>(
                name: "OwnerAccountId",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "TEXT",
                maxLength: 256,
                nullable: true);
            migrationBuilder.AddColumn<Guid>(
                name: "Revision",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "TEXT",
                nullable: false,
                defaultValue: Guid.Empty);
            migrationBuilder.AddColumn<string>(
                name: "VolumeName",
                table: "ServerVolumePasswordWrapImportMarkers",
                type: "TEXT",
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
