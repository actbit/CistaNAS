using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class V8VolumePasswordBootstrap : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "CatalogRevision",
                table: "V8VolumeAuthorities",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "OwnerPasswordWrappedGroupKey",
                table: "V8VolumeAuthorities",
                type: "BLOB",
                maxLength: 1024,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ProtocolVersion",
                table: "V8VolumeAuthorities",
                type: "INTEGER",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "CatalogRevision",
                table: "V8VolumeAuthorities");

            migrationBuilder.DropColumn(
                name: "OwnerPasswordWrappedGroupKey",
                table: "V8VolumeAuthorities");

            migrationBuilder.DropColumn(
                name: "ProtocolVersion",
                table: "V8VolumeAuthorities");
        }
    }
}
