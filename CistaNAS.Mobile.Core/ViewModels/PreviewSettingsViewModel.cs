using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class PreviewSettingsViewModel : ViewModelBase
{
    private readonly AppServices _app;
    [ObservableProperty] private string _imageFile = "";
    [ObservableProperty] private string _imageDecoded = "";
    [ObservableProperty] private string _textSize = "";
    [ObservableProperty] private string _total = "";
    [ObservableProperty] private string _status = "";
    public override string Title => "RAMプレビュー設定";

    public PreviewSettingsViewModel(AppServices app)
    {
        _app = app;
        Load(app.PreviewBudget.Limits);
    }
    private void Load(BufferedPreviewLimits limits)
    {
        ImageFile = limits.ImageFileMiB.ToString();
        ImageDecoded = limits.ImageDecodedMiB.ToString();
        TextSize = limits.TextKiB.ToString();
        Total = limits.TotalMiB.ToString();
    }

    [RelayCommand]
    private void Save()
    {
        if (!int.TryParse(ImageFile, out int file) || !int.TryParse(ImageDecoded, out int decoded)
            || !int.TryParse(TextSize, out int text) || !int.TryParse(Total, out int total)
            || new BufferedPreviewLimits(file, decoded, text, total) is not { IsValid: true } limits)
        {
            Status = "設定範囲内の整数を入力してください。";
            return;
        }
        try { _app.SavePreviewLimits(limits); Status = "保存しました。次のプレビューから適用します。"; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { Status = "設定を保存できませんでした。"; }
    }

    [RelayCommand]
    private void Reset()
    {
        Load(BufferedPreviewLimits.MobileDefault);
        Save();
    }
}
