using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Snapshot of the explicitly admitted initial-file reservation budget.
/// Not physical provider free space and not a reservation or guarantee of a write.
/// Retained completed initial roots remain charged.</summary>
public sealed record V8OwnerWriterInitialCapacity(string Protocol, V8OwnerBootstrapScope Scope,
    int InitialRootLimit, int AvailableInitialRoots, long MaxNewPlainLength)
{
    internal const string LocalProtocol = "verified-local-initial-capacity-v1";
    internal const string NormalProtocol = "verified-normal-initial-capacity-v1";
    [JsonIgnore]
    public long TotalPlainBytes => checked(InitialRootLimit * MaxNewPlainLength);
    [JsonIgnore]
    public long AvailablePlainBytes => checked(AvailableInitialRoots * MaxNewPlainLength);
}
