using CistaNAS.Shared.Media;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class BufferedPreviewLimitsTests
{
    [Fact]
    public void DefaultsAndOverridesKeepDistinctOrdinaryAndV8Limits()
    {
        var d = BufferedPreviewLimits.DesktopDefault;
        Assert.Equal(32 * 1024 * 1024, d.FileLimit(true, false));
        Assert.Equal(8 * 1024 * 1024, d.FileLimit(true, true));
        Assert.Equal(2 * 1024 * 1024, d.FileLimit(false, false));
        Assert.Equal(64 * 1024, d.FileLimit(false, true));
        var changed = new BufferedPreviewLimits(21, 72, 128, 192);
        Assert.Equal(21 * 1024 * 1024, changed.FileLimit(true, true));
        Assert.Equal(128 * 1024, changed.FileLimit(false, false));
        Assert.Equal(changed, BufferedPreviewLimits.Load(changed.Serialize(), d));
        Assert.Equal(d, BufferedPreviewLimits.Load("{\"TotalMiB\":-1}", d));
    }

    [Fact]
    public async Task SimultaneousFileReservationsNeverOvercommit()
    {
        var budget = new BufferedPreviewBudget(new(4, 4, 128, 8));
        var leases = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() =>
        {
            try { return budget.ReserveFile(1024 * 1024, true, false); }
            catch (BufferedPreviewLimitException) { return null; }
        })));
        Assert.Equal(8, leases.Count(l => l is not null));
        Assert.Equal(8 * 1024 * 1024, budget.ReservedBytes);
        foreach (var lease in leases) { lease?.Dispose(); lease?.Dispose(); }
        Assert.Equal(0, budget.ReservedBytes);
    }

    [Fact]
    public void ImageSourceExpandedAndAggregateBoundsAreIndependent()
    {
        const int m = 1024 * 1024;
        var budget = new BufferedPreviewBudget(new(2, 4, 64, 8));
        Assert.Throws<BufferedPreviewLimitException>(() => budget.ReserveFile(2 * m + 1, true, false));
        using var bytes = budget.ReserveFile(2 * m, true, false);
        Assert.Throws<BufferedPreviewLimitException>(() => budget.ReserveImage(4 * m + 1, 5 * m));
        Assert.Throws<BufferedPreviewLimitException>(() => budget.ReserveImage(4 * m, 6 * m + 1));
        using var raster = budget.ReserveImage(4 * m, 6 * m);
        Assert.Equal(8 * m, budget.ReservedBytes);
    }

    [Fact]
    public void LoweredBudgetDoesNotEvictOrAdmitNewFramesUntilReleased()
    {
        const int m = 1024 * 1024;
        var budget = new BufferedPreviewBudget(new(16, 16, 128, 16));
        using var old = budget.ReserveFile(12 * m, true, true);
        budget.SetLimits(new(16, 16, 128, 8));
        Assert.Equal(12 * m, budget.ReservedBytes);
        Assert.Throws<BufferedPreviewLimitException>(() => budget.ReserveFile(1, true, true));
        old.Dispose();
        using var accepted = budget.ReserveFile(8 * m, true, true);
        Assert.Equal(8 * m, budget.ReservedBytes);
    }

    [Fact]
    public void MobileSettingsSaveInvalidAndResetPersist()
    {
        var settings = new MemoryAppSettings();
        using var app = new AppServices(new MemorySecureKeyStore(), settings, new RecordingFileViewer());
        var vm = new PreviewSettingsViewModel(app) { ImageFile = "19", ImageDecoded = "64", TextSize = "260", Total = "128" };
        vm.SaveCommand.Execute(null);
        var expected = new BufferedPreviewLimits(19, 64, 260, 128);
        Assert.Equal(expected, app.PreviewBudget.Limits);
        vm.Total = "-1";
        vm.SaveCommand.Execute(null);
        Assert.Equal(expected, app.PreviewBudget.Limits);
        using var restored = new AppServices(new MemorySecureKeyStore(), settings, new RecordingFileViewer());
        Assert.Equal(expected, restored.PreviewBudget.Limits);
        vm.ResetCommand.Execute(null);
        Assert.Equal(BufferedPreviewLimits.MobileDefault, app.PreviewBudget.Limits);
    }

    [Fact]
    public void DesktopSettingsAtomicPersistenceAndInvalidRejection()
    {
        string path = Path.Combine(Path.GetTempPath(), "cistanas-preview-" + Guid.NewGuid(), "preview.json");
        try
        {
            var settings = new DesktopPreviewSettings(path);
            var expected = new BufferedPreviewLimits(32, 64, 512, 192);
            settings.Save(expected);
            Assert.Equal(expected, new DesktopPreviewSettings(path).MemoryBudget.Limits);
            Assert.Throws<ArgumentOutOfRangeException>(() => settings.Save(expected with { TotalMiB = 2 }));
            Assert.Equal(expected, settings.MemoryBudget.Limits);
            Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!));
        }
        finally { if (Directory.Exists(Path.GetDirectoryName(path)!)) Directory.Delete(Path.GetDirectoryName(path)!, true); }
    }

    [Fact]
    public void V8TextOverrideStillUsesStrictUtf8()
    {
        var bytes = Enumerable.Repeat((byte)'a', 65537).ToArray();
        Assert.Throws<InvalidDataException>(() => V8ReceiverSlotsViewModel.DecodeReceivedPreview(bytes));
        Assert.Equal(bytes.Length, V8ReceiverSlotsViewModel.DecodeReceivedPreview(bytes, bytes.Length).Length);
        Assert.Throws<System.Text.DecoderFallbackException>(() =>
            V8ReceiverSlotsViewModel.DecodeReceivedPreview(new byte[] { 0xff }, 1024));
    }

    [Fact]
    public async Task MobileOversizeRejectedBeforeNetworkRead()
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.PreviewBudget.SetLimits(new(1, 16, 1, 16));
        var metadata = new FileMetadata { Name = "note.txt", Length = 1025 };
        await Assert.ThrowsAsync<BufferedPreviewLimitException>(() => app.BufferedFiles.ReadForPreviewAsync(
            "fixture", "note.txt", "note.txt", false, metadata, null, app.PreviewBudget, false, default));
        Assert.Equal(0, app.PreviewBudget.ReservedBytes);
    }
}
