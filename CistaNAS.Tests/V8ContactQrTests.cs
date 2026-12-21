using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8ContactQrTests
{
    private static readonly Guid Deployment = Guid.Parse("2c8ee28e-f3cf-4469-b7af-ed7da28c321a");

    [Theory]
    [InlineData("alice-端末")]
    [InlineData("maximum")]
    public void PngRoundtripUsesFullPinAndRequiresMatchingSeparateCard(string user)
    {
        if (user == "maximum") user = new string('x', 256);
        var card = V8ContactIdentity.CreateCard(Deployment, user, new byte[V8SlotSignatures.PublicKeyLength]);
        byte[] png = V8ContactQrFiles.EncodePng(card);
        var candidate = V8ContactQrFiles.DecodeImage(png);
        Assert.Equal(Deployment, candidate.DeploymentId);
        Assert.Equal(user, candidate.AccountId);
        Assert.Equal(64, candidate.Fingerprint.Length);
        Assert.Equal(card.Fingerprint, candidate.Fingerprint);
        Assert.Equal(user, candidate.ConfirmCard(card, Deployment).OwnerId);

        byte[] different = new byte[V8SlotSignatures.PublicKeyLength];
        different[0] = 1;
        var otherKey = V8ContactIdentity.CreateCard(Deployment, user, different);
        Assert.Throws<InvalidDataException>(() => candidate.ConfirmCard(otherKey, Deployment));
        Assert.Throws<InvalidDataException>(() => candidate.ConfirmCard(card with { UserId = "somebody-else" }, Deployment));
        Assert.Throws<InvalidDataException>(() => candidate.ConfirmCard(card, Guid.NewGuid()));
        Assert.Throws<InvalidDataException>(() => candidate.ConfirmCard(null, Deployment));
    }

    [Theory]
    [InlineData("https://example.com")]
    [InlineData("CISTANAS-V8-PIN2:2c8ee28ef3cf4469b7afed7da28c321a:YWJj:ABC")]
    [InlineData("CISTANAS-V8-PIN1:2c8ee28ef3cf4469b7afed7da28c321a:YWJj:ABC")]
    public void UnknownOrTruncatedPayloadIsRejected(string payload) =>
        Assert.False(V8ContactQr.TryParse(payload, out _));

    [Fact]
    public void BoundedInputRejectsOversizedOrUndecodableImages()
    {
        Assert.False(V8ContactQr.TryParse(new string('x', 461), out _));
        Assert.Throws<InvalidDataException>(() => V8ContactQrFiles.DecodeImage(new byte[4 * 1024 * 1024 + 1]));
        Assert.Throws<InvalidDataException>(() => V8ContactQrFiles.DecodeImage([1, 2, 3]));
        Assert.Throws<InvalidDataException>(() => V8ContactQr.Decode([], V8ContactQr.MaxImageSide + 1, 4));
        Assert.Throws<InvalidDataException>(() => V8ContactQr.Decode(new byte[15], 2, 2));
    }
}
