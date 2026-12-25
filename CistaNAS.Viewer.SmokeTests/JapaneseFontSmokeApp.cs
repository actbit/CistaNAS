using Avalonia;
using Avalonia.Media;
using Avalonia.Media.TextFormatting;
using Avalonia.Themes.Fluent;

namespace CistaNAS.Viewer.SmokeTests;

/// <summary>Exercise the native font shaper without opening a window or reading user settings.</summary>
internal sealed class JapaneseFontSmokeApp : Application
{
    public override void Initialize() => Styles.Add(new FluentTheme());

    public static int Run()
    {
        AppBuilder.Configure<JapaneseFontSmokeApp>().UsePlatformDetect().SetupWithoutStarting();
        // Keep the normal face test first: a previously shaped bold run must not hide a fallback regression.
        string[] samples =
        [
            "保存済みの接続先",
            "新しい接続先",
            "接続先の名前",
            "接続",
            "保存",
            "認証情報は保存されません。HTTPS",
            "CistaNAS サーバーに接続"
        ];
        int passed = 0;
        foreach (var weight in new[] { FontWeight.Normal, FontWeight.SemiBold })
        {
            foreach (string sample in samples)
            {
                using var layout = new TextLayout(sample, new Typeface(FontFamily.Default, weight: weight), 16, Brushes.Black);
                var runs = layout.TextLines.SelectMany(line => line.TextRuns).OfType<ShapedTextRun>().ToArray();
                var glyphs = runs.SelectMany(run => run.GlyphRun.GlyphInfos).ToArray();
                if (string.Concat(runs.Select(run => run.Text.ToString())) != sample ||
                    glyphs.Length != sample.Length || glyphs.Any(glyph => glyph.GlyphIndex == 0))
                    throw new InvalidOperationException($"Incomplete or missing glyphs in {sample} ({weight}).");

                Console.WriteLine($"FONT_LAYOUT_OK WEIGHT={weight} GLYPHS={glyphs.Length} FONTS={string.Join(",", runs.Select(r => r.GlyphRun.GlyphTypeface.FamilyName).Distinct())}");
                passed++;
            }
        }
        Console.WriteLine($"JAPANESE_FONT_LAYOUT_PASS SAMPLES={passed} NATIVE_PLATFORM");
        return 0;
    }
}
