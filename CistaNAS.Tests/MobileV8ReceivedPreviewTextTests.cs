using CistaNAS.Mobile.Core.ViewModels;
using Xunit;

namespace CistaNAS.Tests;

public sealed class MobileV8ReceivedPreviewTextTests
{
    [Fact]
    public void PreviewAcceptsEmptyBomAndExactBoundButRejectsBinaryAndOversize()
    {
        Assert.Empty(V8ReceiverSlotsViewModel.DecodeReceivedPreview([]));
        Assert.Equal("あ\n", V8ReceiverSlotsViewModel.DecodeReceivedPreview([0xef, 0xbb, 0xbf, 0xe3, 0x81, 0x82, 10]));
        byte[] exact = new byte[V8ReceiverSlotsViewModel.ReceivedPreviewLimit];
        Array.Fill(exact, (byte)'A');
        Assert.Equal(exact.Length, V8ReceiverSlotsViewModel.DecodeReceivedPreview(exact).Length);
        Assert.Throws<InvalidDataException>(() => V8ReceiverSlotsViewModel.DecodeReceivedPreview(new byte[exact.Length + 1]));
        Assert.Throws<InvalidDataException>(() => V8ReceiverSlotsViewModel.DecodeReceivedPreview([0]));
        Assert.Throws<System.Text.DecoderFallbackException>(() => V8ReceiverSlotsViewModel.DecodeReceivedPreview([0xff]));
    }
}
