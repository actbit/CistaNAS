using System.Net;
using SMBLibrary;
using SMBLibrary.Authentication.GSSAPI;
using SMBLibrary.Authentication.NTLM;
using SMBLibrary.Server;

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
/// E2EEクライアントプロセス内でのみ動作する SMB3 ゲートウェイ。
/// SMB1 と SMB2 は無効化し、SMB3 のみを Direct TCP で localhost（既定）へ公開する。
/// </summary>
public sealed class E2eeSmb3Gateway : IAsyncDisposable, IDisposable
{
    private readonly E2eeFileSystem _fileSystem;
    private readonly E2eeSmb3GatewayOptions _options;
    private SMBServer? _server;
    private E2eeSmbFileStore? _store;
    private int _disposed;

    public E2eeSmb3Gateway(E2eeFileSystem fileSystem, E2eeSmb3GatewayOptions? options = null)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _options = options ?? new E2eeSmb3GatewayOptions();
    }

    public bool IsRunning => Volatile.Read(ref _server) is not null;
    public int Port => _options.Port;
    public E2eeSmb3GatewayOptions Options => _options;

    public Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        _options.Validate();
        ct.ThrowIfCancellationRequested();
        if (_server is not null) throw new InvalidOperationException("SMB3ゲートウェイは既に起動しています。");

        var shares = new SMBShareCollection();
        var store = new E2eeSmbFileStore(_fileSystem);
        var share = new FileSystemShare(_options.ShareName, store, CachingPolicy.NoCaching);
        share.AccessRequested += OnAccessRequested;
        shares.Add(share);

        var authentication = new IndependentNTLMAuthenticationProvider(
            username => _options.PasswordResolver!(username));
        var server = new SMBServer(shares, new GSSProvider(authentication));
        server.ConnectionRequested += OnConnectionRequested;
        try
        {
            // SMBLibrary's enableSMB1/enableSMB2 switches are deliberately false.
            // This prevents protocol fallback; the only enabled family is SMB3.
            // The signing/encryption options are immutable security policy;
            // insecure configurations are rejected before the listener opens.
            server.Start(_options.ListenAddress, SMBTransportType.DirectTCPTransport,
                false, false, true, TimeSpan.FromMinutes(2));
            _store = store;
            _server = server;
            return Task.CompletedTask;
        }
        catch
        {
            server.ConnectionRequested -= OnConnectionRequested;
            share.AccessRequested -= OnAccessRequested;
            store.Dispose();
            throw;
        }
    }

    public Task StopAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        SMBServer? server = Interlocked.Exchange(ref _server, null);
        E2eeSmbFileStore? store = Interlocked.Exchange(ref _store, null);
        if (server is not null)
        {
            server.ConnectionRequested -= OnConnectionRequested;
            try { server.Stop(); }
            catch { }
        }
        store?.Dispose();
        return Task.CompletedTask;
    }

    private void OnConnectionRequested(object? sender, ConnectionRequestEventArgs e)
    {
        IPAddress address = e.IPEndPoint.Address;
        e.Accept = _options.AllowLan
            ? _options.RemoteClientPolicy?.Invoke(address) == true
            : IPAddress.IsLoopback(address);
    }

    private void OnAccessRequested(object? sender, AccessRequestArgs e)
    {
        e.Allow = _options.UserAccessPolicy?.Invoke(e.UserName, e.RequestedAccess) ?? true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        StopAsync().GetAwaiter().GetResult();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
