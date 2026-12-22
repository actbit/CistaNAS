from pathlib import Path
import subprocess
root=Path("app/src")
base="b9b0122c9ad668efd5291044ccef296e5b49207b"
proposal="d4f40459cfff764b987e06f705aef1f36ccd620e"
def inject(path,a,b):
 p=Path(path); s=p.read_text(encoding='utf-8')
 assert s.count(a)==1,(path,a,s.count(a))
 p.write_text(s.replace(a,b),encoding='utf-8')
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==base
for path in ["CistaNAS.Web.Data/Identity/ServerVolumePasswordWrapImportMarker.cs","CistaNAS.Web.Data/Identity/ServerVolumePasswordWrapRecord.cs","CistaNAS.Web/Services/ServerVolumePasswordPublisher.cs","CistaNAS.Web/Services/ServerVolumePasswordWrapAuthority.cs","CistaNAS.Web/Services/ServerVolumePasswordWrapImportPlan.cs","CistaNAS.Web/Services/ServerVolumePasswordWrapImportWriter.cs","CistaNAS.Web/Services/ServerVolumePasswordWrapPreparation.cs"]:
 p=root/path
 assert not p.exists(), path
 p.write_bytes(subprocess.check_output(["git","-C",str(root),"show",f"{proposal}:{path}"]))
inject(str(root/"CistaNAS.Web.Data/Identity/AppDbContext.cs"),
       "        E2eeCatalogImport.Configure(builder);",
       "        E2eeCatalogImport.Configure(builder);\n        ServerVolumePasswordWrapRecord.Configure(builder);\n        ServerVolumePasswordWrapImportMarker.Configure(builder);")
inject(str(root/"CistaNAS.Web/Volume/VolumeHeader.cs"),
       "        header.AddUserWrap(username, password, master, kdf);\n        return (header, master);",
       "        header.EnsureVolumeId();\n        header.AddUserWrap(username, password, master, kdf);\n        return (header, master);")
Path("app/src/CistaNAS.Web/Services/VolumeService.QaCanonicalRotation.cs").write_text(Path("QaCanonicalRotation.cs").read_text(),encoding="utf-8")
inject("app/src/CistaNAS.Web/Services/VolumeService.Lifecycle.cs",
       'masterKey = header.UnwrapMasterKey(username, password, out bool usedPreviousWrap)',
       'var (passwordHeader, canonical) = await QaMountPasswordHeaderAsync(name, header, username);\n                masterKey = passwordHeader.UnwrapMasterKey(username, password, out bool usedPreviousWrap)')
inject("app/src/CistaNAS.Web/Services/VolumeService.Lifecycle.cs",
       'if (!usedPreviousWrap && header.ClearStalePreviousWrap(username))',
       'if (!canonical && !usedPreviousWrap && header.ClearStalePreviousWrap(username))')
inject("app/src/CistaNAS.Web/Services/AccountService.cs",
       '        var result = await userManager.ChangePasswordAsync(user, oldPassword, newPassword);',
       '''        if (Environment.GetEnvironmentVariable("CISTANAS_QA_CANONICAL_PASSWORDS") == "1")
        {
            await using var isolated = scopeFactory.CreateAsyncScope();
            var service = isolated.ServiceProvider.GetRequiredService<VolumeService>();
            if (!await service.QaRotateAtomicallyAsync(user, oldPassword, newPassword)) return false;
            WebDav.BasicAuthHandler.InvalidateUser(username);
            jwtSecurityStampCache?.Invalidate(username);
            return true;
        }
        var result = await userManager.ChangePasswordAsync(user, oldPassword, newPassword);''')
inject("app/src/CistaNAS.Web/Services/ServerVolumePasswordPublisher.cs",
       '            await tx.CommitAsync(ct);',
       '''            if (Environment.GetEnvironmentVariable("CISTANAS_QA_REWRAP_MARKER") is string marker)
            {
                File.WriteAllText(marker, "Identity and both canonical writes executed, before commit");
                await Task.Delay(Timeout.Infinite, ct);
            }
            await tx.CommitAsync(ct);''')
