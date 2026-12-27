using System.Buffers.Binary;
using System.Text.Json;
using CistaNAS.Shared.Media;
using CistaNAS.Wasm.Services;

namespace CistaNAS.PlaywrightTests;

[Collection("Playwright")]
public sealed class V8BrowserImagePreviewTests(PlaywrightWebAppFixture fixture)
{
    private const string Png = "iVBORw0KGgoAAAANSUhEUgAAAA0AAAAHCAIAAABcElBNAAAAFUlEQVR4nGP8IBLAQARgIkbRMFIHAHqnAWKxta8WAAAAAElFTkSuQmCC";
    private const string Jpeg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAIBAQEBAQIBAQECAgICAgQDAgICAgUEBAMEBgUGBgYFBgYGBwkIBgcJBwYGCAsICQoKCgoKBggLDAsKDAkKCgr/2wBDAQICAgICAgUDAwUKBwYHCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgr/wAARCAAHAA0DASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5zooorwz/AGkP/9k=";
    private const string AnimatedPng = "iVBORw0KGgoAAAANSUhEUgAAAA0AAAAHCAIAAABcElBNAAAACGFjVEwAAAACAAAAAPONk3AAAAAaZmNUTAAAAAAAAAANAAAABwAAAAAAAAAAAAEACgAAmEz0RQAAABVJREFUeJxj/CASwEAEYCJG0TBSBwB6pwFisbWvFgAAABpmY1RMAAAAAQAAAA0AAAAHAAAAAAAAAAAAAQAKAAADPx6RAAAAGGZkQVQAAAACeJxjZPjPQAxgIkrV8FEHAB25AQ367+l+AAAAAElFTkSuQmCC";

    [Fact]
    public void PreflightRejectsAnimationTruncatedAndExcessiveRaster()
    {
        var png = Convert.FromBase64String(Png);
        var jpeg = Convert.FromBase64String(Jpeg);
        Assert.Equal(new V8BrowserImageGeometry("image/png", 13, 7), V8BrowserImageGeometry.Read(png));
        Assert.Equal(new V8BrowserImageGeometry("image/jpeg", 13, 7), V8BrowserImageGeometry.Read(jpeg));
        Assert.Throws<InvalidDataException>(() => V8BrowserImageGeometry.Read(Convert.FromBase64String(AnimatedPng)));
        Assert.Throws<InvalidDataException>(() => V8BrowserImageGeometry.Read(jpeg[..^2]));
        Assert.Throws<InvalidDataException>(() => V8BrowserImageGeometry.Read(png[..^1]));
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(16, 4), 100_000);
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(20, 4), 100_000);
        var inflated = V8BrowserImageGeometry.Read(png);
        var budget = new BufferedPreviewBudget(BufferedPreviewLimits.MobileDefault with { ImageFileMiB = 1 });
        Assert.Throws<BufferedPreviewLimitException>(() => inflated.Reserve(budget, png.Length));
        Assert.Throws<BufferedPreviewLimitException>(() => budget.ReserveFile(2L * 1024 * 1024, image: true, v8: true));
        Assert.Equal(0, budget.ReservedBytes);
        using (var imageLease = V8BrowserImageGeometry.Read(jpeg).Reserve(budget, jpeg.Length))
            Assert.True(budget.ReservedBytes > 0);
        Assert.Equal(0, budget.ReservedBytes);
    }

    [Theory]
    [InlineData(Png, "image/png")]
    [InlineData(Jpeg, "image/jpeg")]
    public async Task RealChromiumStillFrameDrawsAndClearsWithoutBlobUrl(string source, string type)
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync(fixture.BaseUrl);
        var result = await page.EvaluateAsync<JsonElement>(@"async a => {
            const m = await import('./js/v8ImagePreview.js');
            const canvas = document.createElement('canvas');
            document.body.appendChild(canvas);
            const bytes = Uint8Array.from(atob(a.source), c => c.charCodeAt(0));
            const ok = await m.drawV8StillImage(canvas, bytes, a.type, 13, 7, 1600);
            const pixel = Array.from(canvas.getContext('2d').getImageData(0,0,1,1).data);
            const width = canvas.width, height = canvas.height;
            m.clearV8StillImage(canvas);
            const cleared = canvas.width === 0 && canvas.height === 0;
            canvas.remove();
            return { ok, pixel, width, height, cleared, inputCleared: bytes.every(x => x === 0) };
        }", new { source, type });
        Assert.True(result.GetProperty("ok").GetBoolean());
        Assert.Equal(13, result.GetProperty("width").GetInt32());
        Assert.Equal(7, result.GetProperty("height").GetInt32());
        var pixel = result.GetProperty("pixel").EnumerateArray().Select(p => p.GetInt32()).ToArray();
        Assert.InRange(pixel[0], 232, 248);
        Assert.InRange(pixel[1], 12, 28);
        Assert.InRange(pixel[2], 72, 88);
        Assert.Equal(255, pixel[3]);
        Assert.True(result.GetProperty("cleared").GetBoolean());
        Assert.True(result.GetProperty("inputCleared").GetBoolean());
        Console.WriteLine("V8_BROWSER_STILL_IMAGE_NATIVE_CANVAS " + type + " 13x7 GEOMETRY AND PIXELS VERIFIED CLEARED");
    }
}
