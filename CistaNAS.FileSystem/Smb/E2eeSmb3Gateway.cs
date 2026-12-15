using System.Net;

namespace CistaNAS.FileSystem.Smb;

/// <summary>ローカル SMB3 ゲートウェイの待受・認証・公開ポリシー。</summary>
public sealed record E2eeSmb3GatewayOptions
{
    public string ShareName { get; init; } = "CistaNAS";
    public IPAddress ListenAddress { get; init; } = IPAddress.Loopback;
    public int Port { get; init; } = 445;
    public bool AllowLan { get; init; }
    public bool RequireSigning { get; init; } = true;
    public bool EnableEncryption { get; init; } = true;
    public Func<string, string?>? PasswordResolver { get; init; }
    public Func<string, System.IO.FileAccess, bool>? UserAccessPolicy { get; init; }
    public Func<IPAddress, bool>? RemoteClientPolicy { get; init; }

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(ShareName) || ShareName.IndexOfAny('\\', '/') >= 0)
            throw new ArgumentException("SMB share name is invalid.", nameof(ShareName));
        if (Port != 445)
            throw new ArgumentOutOfRangeException(nameof(Port), "SMBLibraryのDirect TCP待受は445番ポートです。");
        if (PasswordResolver is null)
            throw new InvalidOperationException("ローカルSMB3ゲートウェイには認証用PasswordResolverが必要です。");
        if (!RequireSigning)
            throw new InvalidOperationException("E2EE SMB3ゲートウェイでは署名を無効化できません。");
        if (!EnableEncryption)
            throw new InvalidOperationException("E2EE SMB3ゲートウェイでは暗号化を無効化できません。");
        if (!AllowLan && !IPAddress.IsLoopback(ListenAddress))
            throw new InvalidOperationException("LAN公開を許可しない場合、SMBゲートウェイはlocalhostでのみ待受できます。");
        if (AllowLan && RemoteClientPolicy is null)
            throw new InvalidOperationException("LAN公開には明示的なRemoteClientPolicyが必要です。");
    }
}

/// <summary>
/// Reserved local SMB3 gateway entry point. The current adapter is not a
/// transport that can enforce the required SMB3-only signing and encryption policy.
/// </summary>
public sealed class E2eeSmb3Gateway : IAsyncDisposable, IDisposable
{
    private readonly E2eeSmb3GatewayOptions _options;
    private int _disposed;

    public E2eeSmb3Gateway(E2eeFileSystem fileSystem, E2eeSmb3GatewayOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(fileSystem);
        _options = options ?? new E2eeSmb3GatewayOptions();
    }

    public bool IsRunning => false;
    public int Port => _options.Port;
    public E2eeSmb3GatewayOptions Options => _options;

    public Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        _options.Validate();
        ct.ThrowIfCancellationRequested();

        // SMBLibrary 1.5.8.1 refuses SMB3 when SMB2 is disabled. Turning SMB2
        // on would not enforce this gateway's required SMB3-only policy.
        // Do not start a listener until an enforcing transport is available.
        throw new PlatformNotSupportedException(
            "SMB3 gateway unavailable: the current SMBLibrary backend cannot start in SMB3-only mode. No listener was opened.");
    }

    public Task StopAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public void Dispose() => Interlocked.Exchange(ref _disposed, 1);

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
