using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CistaNAS.Web.Migrations.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class V8InitialNameLineage : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "InitialNameGeneration",
                table: "V8FileDescriptors",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "InitialNameSaveId",
                table: "V8FileDescriptors",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "InitialNameSha256",
                table: "V8FileDescriptors",
                type: "bytea",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_V8FileDescriptors_InitialNameLineage",
                table: "V8FileDescriptors",
                sql: "(\"InitialNameSaveId\" IS NULL AND \"InitialNameGeneration\" IS NULL AND \"InitialNameSha256\" IS NULL)\nOR (\"InitialNameSaveId\" IS NOT NULL AND \"InitialNameSaveId\" <> '00000000-0000-0000-0000-000000000000'\n    AND \"InitialNameGeneration\" IS NOT NULL AND \"InitialNameGeneration\" = 1\n    AND \"InitialNameGeneration\" <= \"Generation\" AND \"InitialNameSha256\" IS NOT NULL)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_V8FileDescriptors_InitialNameLineage",
                table: "V8FileDescriptors");

            migrationBuilder.DropColumn(
                name: "InitialNameGeneration",
                table: "V8FileDescriptors");

            migrationBuilder.DropColumn(
                name: "InitialNameSaveId",
                table: "V8FileDescriptors");

            migrationBuilder.DropColumn(
                name: "InitialNameSha256",
                table: "V8FileDescriptors");
        }
    }
}
