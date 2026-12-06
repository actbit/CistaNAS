using Xunit;

namespace CistaNAS.Tests;

/// <summary>
/// Bouncy Castle の複合 KEM 実装は、テスト間で並列に鍵生成すると
/// SHAKE の内部状態を競合させることがあるため、v3/v4 の KEM テストを直列化する。
/// </summary>
[CollectionDefinition("PQC crypto", DisableParallelization = true)]
public sealed class V4PqCryptoCollection
{
}
