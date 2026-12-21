using System.Text;
using CistaNAS.Shared.Crypto.V8;
using ZXing;
using ZXing.Common;
using ZXing.QrCode;
using ZXing.Rendering;

namespace CistaNAS.Client.Api;

/// <summary>Public-data QR interchange. Parsing only yields a candidate, never a trusted pin.</summary>
public static class V8ContactQr
{
    private const string Prefix = "CISTANAS-V8-PIN1";
    private const int MaxPayload = 460;
    private const int MaxAccountBytes = 256;
    public const int MaxImageSide = 2048;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public sealed class Candidate
    {
        internal Candidate(Guid deployment, string account, string fingerprint)
            => (DeploymentId, AccountId, Fingerprint) = (deployment, account, fingerprint);

        public Guid DeploymentId { get; }
        public string AccountId { get; }
        public string Fingerprint { get; }

        // Call only after the user explicitly confirms the QR came directly from the
        // intended owner, separate from the untrusted public card being checked.
        public V8VerifiedSlotOwner ConfirmCard(V8ContactIdentityCard? card, Guid currentDeployment)
        {
            if (DeploymentId != currentDeployment) throw new InvalidDataException("Wrong V8 deployment.");
            return V8VerifiedSlotOwner.Confirm(card, currentDeployment, AccountId, Fingerprint);
        }
    }

    public static PixelData Encode(V8ContactIdentityCard card)
    {
        if (!V8ContactIdentity.TryConfirmPin(card, card.DeploymentId, card.UserId, card.Fingerprint, out _)
            || !ValidAccount(card.UserId))
            throw new InvalidDataException("Invalid V8 contact card.");
        string account = Convert.ToBase64String(Utf8.GetBytes(card.UserId));
        string payload = $"{Prefix}:{card.DeploymentId:N}:{account}:{card.Fingerprint.ToUpperInvariant()}";
        return new BarcodeWriterPixelData
        {
            Format = BarcodeFormat.QR_CODE,
            Options = new QrCodeEncodingOptions { Width = 480, Height = 480, Margin = 4 }
        }.Write(payload);
    }

    public static Candidate Decode(byte[] pixels, int width, int height)
    {
        if (width is < 1 or > MaxImageSide || height is < 1 or > MaxImageSide
            || pixels.Length != width * height * 4)
            throw new InvalidDataException("Invalid V8 QR image dimensions.");
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { PossibleFormats = [BarcodeFormat.QR_CODE], TryHarder = true }
        };
        var codes = reader.DecodeMultiple(new RGBLuminanceSource(pixels, width, height, RGBLuminanceSource.BitmapFormat.BGRA32));
        if (codes is not [var code] || !TryParse(code.Text, out var candidate) || candidate is null)
            throw new InvalidDataException("An image with one CistaNAS V8 identity QR is required.");
        return candidate;
    }

    internal static bool TryParse(string? payload, out Candidate? result)
    {
        result = null;
        if (payload is not { Length: > 0 and <= MaxPayload }) return false;
        if (payload.Split(':', 5) is not [Prefix, var deployment, var account, var fingerprint]
            || !Guid.TryParseExact(deployment, "N", out var id) || id == Guid.Empty
            || account.Length is < 4 or > 344
            || fingerprint.Length != 64 || !fingerprint.All(Uri.IsHexDigit))
            return false;

        Span<byte> bytes = stackalloc byte[MaxAccountBytes];
        if (!Convert.TryFromBase64String(account, bytes, out int length)
            || !string.Equals(Convert.ToBase64String(bytes[..length]), account, StringComparison.Ordinal))
            return false;
        try
        {
            string user = Utf8.GetString(bytes[..length]);
            if (!ValidAccount(user)) return false;
            result = new(id, user, fingerprint.ToUpperInvariant());
            return true;
        }
        catch (DecoderFallbackException) { return false; }
    }

    private static bool ValidAccount(string account)
        => !string.IsNullOrWhiteSpace(account) && !account.Any(char.IsControl)
            && Utf8.GetByteCount(account) <= MaxAccountBytes;
}
