namespace CistaNAS.Shared.Crypto.V8;

internal sealed record V8PrivateInitialOverlayCapability(int Protocol, V8PinnedReadScope Target, long MaxPlainLength, int MaxCandidates);

internal static class V8InitialOverlayHttp
{
    internal const int CapabilityVersion = 1;
    internal const string HashHeader = "X-Initial-Overlay-Sha256";

    internal static string DraftPath(V8InitialOverlayReservation r)
        => FormattableString.Invariant($"/overlay/{r.DraftId:D}/{r.SaveId:D}");

    internal static string CandidatePath(V8InitialOverlayCoordinate c)
        => FormattableString.Invariant($"/overlay/{c.DraftId:D}/{c.SaveId:D}/{c.CandidateId:D}/{c.Ordinal}");
}
