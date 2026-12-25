using Avalonia.Controls;
using Avalonia.Interactivity;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8EnrollmentView : UserControl
{
    public V8EnrollmentView() => InitializeComponent();

    private async void ExportPublicCardQrClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8EnrollmentViewModel model)
            await model.ExportPublicCardQrAsync((card, ct) => V8ContactQrFiles.ExportAsync(this, card, ct));
    }

    private async void CopyPublicCardClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8EnrollmentViewModel model)
            await model.CopyPublicCardAsync((card, ct) => V8ContactQrFiles.CopyCardAsync(this, card, ct));
    }
}
