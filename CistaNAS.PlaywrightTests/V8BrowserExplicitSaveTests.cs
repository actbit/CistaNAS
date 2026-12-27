using System.Text.Json;
using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

[Collection("Playwright")]
public sealed class V8BrowserExplicitSaveTests(PlaywrightWebAppFixture fixture)
{
    [Fact]
    public async Task BrowserTransactionalSinkAbortsExistingFileAndStreamsBoundedBlocks()
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync(fixture.BaseUrl);
        var result = await page.EvaluateAsync<JsonElement>("""
            async () => {
                const m = await import('./js/v8ExplicitSave.js');
                const root = await navigator.storage.getDirectory();
                const name = 'v8-explicit-fixture.bin';
                const handle = await root.getFileHandle(name, {create:true});
                const initial = new TextEncoder().encode('retained old bytes');
                const original = await handle.createWritable();
                await original.write(initial);
                await original.close();
                Object.defineProperty(window,'showSaveFilePicker',{configurable:true,value:async()=>handle});
                const aborted = await m.pickV8Save(name);
                const length = 150001;
                await m.startV8Save(aborted,length);
                const first = new Uint8Array(65536).fill(123);
                await m.writeV8Save(aborted,0,first,first.length);
                const cleared = first.every(v=>v===0);
                // Incomplete commits must fail, then abort preserves prior bytes.
                let partialRefused = false;
                try { await m.commitV8Save(aborted); } catch { partialRefused=true; }
                const abortedCleanly = await m.releaseV8Save(aborted);
                const oldText = await (await handle.getFile()).text();
                const id = await m.pickV8Save(name);
                await m.startV8Save(id,length);
                const expected = new Uint8Array(length);
                for(let offset=0;offset<length;) {
                    const count=Math.min(65536,length-offset);
                    const data=new Uint8Array(count);
                    for(let i=0;i<count;i++) data[i]=(offset+i)*31+13 & 255;
                    expected.set(data,offset);
                    await m.writeV8Save(id,offset,data,count);
                    if(!data.every(v=>v===0)) throw new Error('input retained');
                    offset+=count;
                }
                await m.commitV8Save(id);
                const actual = new Uint8Array(length);
                for(let offset=0;offset<length;) {
                    const count=Math.min(65536,length-offset);
                    const block=await m.readBackV8Save(id,offset,count);
                    actual.set(block,offset); block.fill(0);
                    offset+=count;
                }
                const match=actual.every((v,i)=>v===expected[i]);
                actual.fill(0);expected.fill(0);
                await m.releaseV8Save(id);
                const size=(await handle.getFile()).size;
                await root.removeEntry(name);
                return {cleared,partialRefused,abortedCleanly,oldText,match,size};
            }
            """);
        Assert.True(result.GetProperty("cleared").GetBoolean());
        Assert.True(result.GetProperty("partialRefused").GetBoolean());
        Assert.True(result.GetProperty("abortedCleanly").GetBoolean());
        Assert.Equal("retained old bytes", result.GetProperty("oldText").GetString());
        Assert.True(result.GetProperty("match").GetBoolean());
        Assert.Equal(150001, result.GetProperty("size").GetInt32());
        Console.WriteLine("V8_BROWSER_NATIVE_SINK 150001 BLOCKS_64K EXACT_READBACK ABORT_PRESERVES_OLD SYNTHETIC_PICKER");
    }
}
