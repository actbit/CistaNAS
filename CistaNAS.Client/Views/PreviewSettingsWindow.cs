using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using CistaNAS.Client.Services;
using CistaNAS.Shared.Media;

namespace CistaNAS.Client.Views;

public sealed class PreviewSettingsWindow : Window
{
    private readonly TextBox _file = new(), _decoded = new(), _text = new(), _total = new();
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly DesktopPreviewSettings _settings;
    public PreviewSettingsWindow() : this(DesktopPreviewSettings.Default) { }
    internal PreviewSettingsWindow(DesktopPreviewSettings settings)
    {
        _settings = settings;
        Title = "RAMプレビュー設定";
        Width = 470;
        Height = 510;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var panel = new StackPanel { Spacing = 8, Margin = new Thickness(16) };
        void Field(string text, TextBox box)
        {
            panel.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap });
            panel.Children.Add(box);
        }
        Field("画像ファイル上限（MiB、0=既定、1〜128）", _file);
        Field("画像の展開後メモリ上限（MiB、1〜256）", _decoded);
        Field("テキストサイズ上限（KiB、0=既定、1〜16384）", _text);
        Field("同時プレビュー合計RAM（MiB、8〜1024）", _total);
        panel.Children.Add(new TextBlock { TextWrapping = TextWrapping.Wrap,
            Text = "0の場合：通常画像32 MiB・テキスト2 MiB、V8画像8 MiB・テキスト64 KiB。上限超過は表示せず、ディスクに自動保存しません。動画・PDFには適用しません。" });
        var save = new Button { Content = "保存" };
        save.Click += (_, _) => Save();
        var reset = new Button { Content = "既定値に戻す" };
        reset.Click += (_, _) => { Load(BufferedPreviewLimits.DesktopDefault); Save(); };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        buttons.Children.Add(save);
        buttons.Children.Add(reset);
        panel.Children.Add(buttons);
        panel.Children.Add(_status);
        Content = new ScrollViewer { Content = panel };
        Load(_settings.MemoryBudget.Limits);
    }

    private void Load(BufferedPreviewLimits limits)
    {
        _file.Text = limits.ImageFileMiB.ToString();
        _decoded.Text = limits.ImageDecodedMiB.ToString();
        _text.Text = limits.TextKiB.ToString();
        _total.Text = limits.TotalMiB.ToString();
    }
    private void Save()
    {
        if (!int.TryParse(_file.Text, out int file) || !int.TryParse(_decoded.Text, out int decoded)
            || !int.TryParse(_text.Text, out int text) || !int.TryParse(_total.Text, out int total)
            || new BufferedPreviewLimits(file, decoded, text, total) is not { IsValid: true } limits)
        { _status.Text = "設定範囲内の整数を入力してください。"; return; }
        try { _settings.Save(limits); _status.Text = "保存しました。次のプレビューから適用します。"; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { _status.Text = "設定を保存できませんでした。"; }
    }
}
