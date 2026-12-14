using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

/// <summary>Shared ASP.NET Core Data Protection key ring in the identity database.</summary>
internal sealed class DatabaseDataProtectionRepository(IServiceScopeFactory scopeFactory, ILoggerFactory loggerFactory)
    : IXmlRepository
{
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        return db.DataProtectionKeys.AsNoTracking().Select(key => key.Xml).ToArray()
            .Select(xml => XElement.Parse(xml)).ToArray();
    }

    public void StoreElement(XElement element, string friendlyName)
        => StoreElements([element]);

    internal void ImportLegacyKeys(string? configuredPath)
    {
        bool explicitPath = !string.IsNullOrWhiteSpace(configuredPath);
        // A DB that already contains keys is authoritative unless an operator
        // explicitly requests importing an existing ring.
        if (!explicitPath)
        {
            using var scope = scopeFactory.CreateScope();
            if (scope.ServiceProvider.GetRequiredService<AppDbContext>().DataProtectionKeys.Any())
                return;
        }

        var directory = explicitPath
            ? new DirectoryInfo(configuredPath!)
            : FileSystemXmlRepository.DefaultKeyStorageDirectory;
        if (directory is null || !directory.Exists)
        {
            if (explicitPath)
                throw new InvalidOperationException("The configured legacy Data Protection key directory does not exist.");
            return;
        }

        var elements = new FileSystemXmlRepository(directory, loggerFactory).GetAllElements();
        if (explicitPath && !elements.Any(element => element.Name.LocalName == "key"))
            throw new InvalidOperationException("The configured legacy Data Protection directory contains no key XML.");
        if (elements.Count == 0) return;

        StoreElements(elements);
        loggerFactory.CreateLogger<DatabaseDataProtectionRepository>()
            .LogInformation("Imported ASP.NET Core Data Protection key-ring records into the database.");
    }

    private void StoreElements(IEnumerable<XElement> elements)
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var rows = elements.Select(element =>
        {
            string xml = element.ToString(SaveOptions.DisableFormatting);
            return new DataProtectionKeyRecord
            {
                Id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(xml))),
                Xml = xml,
            };
        }).DistinctBy(key => key.Id).ToArray();
        foreach (var key in rows)
        {
            if (db.DataProtectionKeys.Find(key.Id) is null)
                db.DataProtectionKeys.Add(key);
        }

        try { db.SaveChanges(); }
        catch (DbUpdateException)
        {
            // Another instance may have imported the same XML concurrently.
            db.ChangeTracker.Clear();
            if (rows.Any(key => db.DataProtectionKeys.Find(key.Id) is null))
                throw;
        }
        // Cloud-backed SQLite normally syncs in the background. Do not let
        // callers use a new key until the snapshot containing it is durable.
        scope.ServiceProvider.GetService<CloudSqliteSync>()?.UploadIfDirtyAsync().GetAwaiter().GetResult();
    }
}
