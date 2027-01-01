using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
    // Opt-in isolated test only. No listener changes, production route changes, or real accounts.
    private static async Task HoldForAndroidUiAsync(
        string directory, Uri origin, X509Certificate2 certificate, Guid deployment,
        V8SlotSignerPin recipient, V8SlotSignerPin owner, V8ContactIdentityCard ownerCard,
        Guid slotId, Guid volumeId, Guid videoFileId, string slotPassword, string mp4Fixture)
    {
        if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)
            || origin.Scheme != Uri.UriSchemeHttps || origin.Host != "127.0.0.1")
            throw new InvalidOperationException("Android UI fixture requires an existing absolute isolated directory and loopback HTTPS.");
        string ready = Path.Combine(directory, "android-ui-ready.json");
        string done = Path.Combine(directory, "android-ui-done");
        if (File.Exists(ready) || File.Exists(done))
            throw new IOException("Android UI fixture directory must be fresh.");

        using var input = File.OpenRead(mp4Fixture);
        string expectedSha = Convert.ToHexString(await SHA256.HashDataAsync(input));
        var config = new
        {
            Origin = origin.GetLeftPart(UriPartial.Authority),
            Certificate = Convert.ToBase64String(certificate.RawData),
            CertificateSha256 = certificate.GetCertHashString(HashAlgorithmName.SHA256),
            Deployment = deployment,
            RecipientAccount = recipient.UserId,
            RecipientFingerprint = recipient.Fingerprint,
            OwnerAccount = owner.UserId,
            OwnerFingerprint = owner.Fingerprint,
            OwnerCard = JsonSerializer.Serialize(ownerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            SlotId = slotId,
            VolumeId = volumeId,
            VideoFileId = videoFileId,
            Username = "other-fixture",
            LoginPassword = "Synthetic-fixture-Password-8!",
            SlotPassword = slotPassword,
            ExpectedSha = expectedSha,
            LockPreview = Environment.GetEnvironmentVariable("CISTANAS_ANDROID_UI_PREVIEW_LOCK") == "1",
        };
        // Publish the complete configuration only after the generated file was committed and verified.
        string pending = ready + ".pending";
        await using (var output = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            await JsonSerializer.SerializeAsync(output, config);
        File.Move(pending, ready);
        Console.WriteLine("ANDROID_UI_FIXTURE_READY LOOPBACK_HTTPS SIGNED_FILE");

        // A local operator may mark the disposable fixture complete after reading app-only logs.
        // The marker itself is not proof of native playback; no claim of native pass is made here.
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        while (!File.Exists(done))
            await Task.Delay(250, deadline.Token);
        Console.WriteLine("ANDROID_UI_FIXTURE_FINISHED");
    }
}
