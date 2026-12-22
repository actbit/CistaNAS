using Avalonia.Controls;
using Avalonia.Input;
using CistaNAS.Client.ViewModels;

namespace CistaNAS.Client.Views;

public partial class FilePreviewWindow : Window
{
    public FilePreviewWindow()
    {
        InitializeComponent();
        VideoSurface.SeekPendingChanged += notice =>
        {
            VideoSeekNotice.Text = notice ?? "";
            VideoSeekNotice.IsVisible = notice is not null;
        };
        VideoSurface.PlaybackError += message => (DataContext as FilePreviewViewModel)?.ReportVideoError(message);
        Opened += async (_, _) => { if (DataContext is FilePreviewViewModel vm) await vm.RefreshAsync(); };
        Closed += (_, _) =>
        {
            VideoSurface.Input = null;
            (DataContext as FilePreviewViewModel)?.Dispose();
        };
    }
    private void OpenItem(object? sender, TappedEventArgs e) =>
        (DataContext as FilePreviewViewModel)?.OpenCommand.Execute(null);
    private void ToggleVideo(object? sender, Avalonia.Interactivity.RoutedEventArgs e) => VideoSurface.Toggle();
    private void VideoBack(object? sender, Avalonia.Interactivity.RoutedEventArgs e) => VideoSurface.Seek(-10_000);
    private void VideoForward(object? sender, Avalonia.Interactivity.RoutedEventArgs e) => VideoSurface.Seek(10_000);
}
