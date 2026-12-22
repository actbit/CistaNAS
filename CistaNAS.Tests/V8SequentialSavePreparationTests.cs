using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8SequentialSavePreparationTests
{
    [Fact]
    public async Task FiveMiBCreateAndSixteenMiBReplacementVerifyEveryByteAndReplayExactOperation()
    {
        using var fixture = new Setup();
        var retained = new byte[64 * 1024];
        using var five = new GeneratedInput(5 * 1024 * 1024 + 19, 7);
        using var sixteen = new GeneratedInput(16 * 1024 * 1024, 43);
        using var expectedFirst = new GeneratedInput(five.Length, 7);
        using var expectedSecond = new GeneratedInput(sixteen.Length, 43);

        fixture.Store.DropOrdinal = 1;
        fixture.Store.DropFinalizeReply = true;
        var first = await fixture.SaveAsync(five, 1);
        Assert.Equal(1, first.Published.ContentGeneration);
        Assert.Equal(2, fixture.Store.ExactStageAttempts[(first.SaveId, 1)]);
        Assert.Equal(2, fixture.Store.CommitAttempts[first.SaveId]);
        Assert.Equal(SHA256.HashData(expectedFirst), await fixture.ReadCurrentShaAsync(retained));

        fixture.Store.DropOrdinal = -1;
        fixture.Store.BeforeStage = stage => Assert.Equal(1L, fixture.Store.Current!.Reservation.Target.ContentGeneration);
        var second = await fixture.SaveAsync(sixteen, 2);
        Assert.Equal(2, second.Published.ContentGeneration);
        Assert.Equal(16, fixture.Store.Current!.Objects.Count);
        Assert.Equal(SHA256.HashData(expectedSecond), await fixture.ReadCurrentShaAsync(retained));
        Assert.Equal(2, fixture.Store.CommittedCount);
        Assert.InRange(sixteen.MaxReadRequest, 1, 1024 * 1024);
        Assert.InRange(fixture.Store.MaxStageBytes, 1, 1024 * 1024 + 44);
        Console.WriteLine($"V8_SEQ_PROTO_16MIB_SHA {Convert.ToHexString(await fixture.ReadCurrentShaAsync(retained))} plainRequestedPeak={sixteen.MaxReadRequest} stagedPayloadPeak={fixture.Store.MaxStageBytes}");
    }

    [Fact]
    public async Task ShortOrdinaryReplacementLeavesPriorCommittedGenerationAndHashUntouched()
    {
        using var fixture = new Setup();
        using var origin = new GeneratedInput(5 * 1024 * 1024 + 19, 17);
        using var expected = new GeneratedInput(origin.Length, 17);
        await fixture.SaveAsync(origin, 1);
        using var shortInput = new GeneratedInput(5 * 1024 * 1024 - 1, 11);
        await Assert.ThrowsAsync<EndOfStreamException>(() => fixture.SaveAsync(shortInput, 2, 5 * 1024 * 1024));
        Assert.Equal(1L, fixture.Store.Current!.Reservation.Target.ContentGeneration);
        Assert.Equal(1, fixture.Store.CommittedCount);
        Assert.Equal(SHA256.HashData(expected), await fixture.ReadCurrentShaAsync(new byte[64 * 1024]));
        Console.WriteLine("V8_SEQ_PROTO_SHORT_INPUT_OLD_GENERATION_UNCHANGED");
    }

    private sealed class Setup : IDisposable
    {
        private readonly byte[] _group = RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _passphrase = "sequential QA synthetic phrase"u8.ToArray();
        private readonly CancellationTokenSource _login = new();
        private readonly V8IdentityEnrollment _enrollment;
        private readonly V8FileDekContext _file = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        private readonly V8SlotSignerPin _pin;
        internal readonly RecordingTransport Store;

        public Setup()
        {
            const string user = "qa-sequential-owner";
            _enrollment = V8CommunicationIdentity.CreateEnrollment(_passphrase,
                V8CommunicationIdentity.CreateSalt(), 1, _file.DeploymentId, user);
            _pin = new(user, _enrollment.Card.Fingerprint);
            Store = new(_pin, _enrollment.Card);
        }

        internal Task<V8SequentialCommitReceipt> SaveAsync(GeneratedInput source, long generation, long? declared = null)
            => V8SequentialSavePreparation.SaveAsync(new(new(_file, generation), Guid.NewGuid(),
                declared ?? source.Length, V8SequentialSavePreparation.PlainChunkLimit), source, _group,
                _pin, _passphrase, _enrollment.Salt, 1, Store, _login.Token);

        internal async Task<byte[]> ReadCurrentShaAsync(byte[] window)
        {
            var committed = Store.Current!;
            var scope = committed.Reservation.Target;
            var verified = V8ConferredFileVerification.VerifyMetadata(scope, _pin, _enrollment.Card,
                committed.OwnerProof, committed.EncryptedMetadata);
            Assert.NotNull(verified);
            var desc = V8ReadManifestCommitment.OpenVerifiedLayout(scope, verified, committed.Dek, _group,
                committed.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(scope, desc, _group, (request, outbound, _) =>
            {
                var data = Store.Staged[(committed.Reservation.SaveId, request.Ordinal)];
                data.AsSpan().CopyTo(outbound.Span);
                return ValueTask.FromResult(new V8PinnedChunkReceipt(request, data.Length));
            }, _login.Token);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (long offset = 0; offset < reader.Length;)
            {
                int n = await reader.ReadAsync(offset, window);
                Assert.True(n > 0);
                hash.AppendData(window.AsSpan(0, n));
                offset += n;
            }
            return hash.GetHashAndReset();
        }

        public void Dispose()
        {
            _login.Cancel();
            _login.Dispose();
            CryptographicOperations.ZeroMemory(_group);
            CryptographicOperations.ZeroMemory(_passphrase);
        }
    }

    // Tests ONLY: server-shaped immutable state, copies encrypted bytes to its
    // own arrays; it cannot establish SQL durability or actual service restart.
    private sealed class RecordingTransport(V8SlotSignerPin pin, V8ContactIdentityCard card) : IV8SequentialSaveTransport
    {
        internal readonly Dictionary<Guid, V8SequentialReservation> Reservations = [];
        internal readonly Dictionary<(Guid SaveId, int Ordinal), byte[]> Staged = [];
        internal readonly Dictionary<(Guid SaveId, int Ordinal), int> ExactStageAttempts = [];
        internal readonly Dictionary<Guid, int> CommitAttempts = [];
        private readonly Dictionary<Guid, byte[]> _committedFrames = [];
        internal V8SequentialCommitIntent? Current;
        internal int CommittedCount => _committedFrames.Count;
        internal int DropOrdinal = -1;
        internal bool DropFinalizeReply;
        internal int MaxStageBytes;
        internal Action<V8SequentialObject>? BeforeStage;

        public Task BeginAsync(V8SequentialReservation reservation, CancellationToken ct)
        {
            Assert.Equal(Current?.Reservation.Target.ContentGeneration ?? 0, reservation.PreviousGeneration);
            if (!Reservations.TryAdd(reservation.SaveId, reservation))
                Assert.Equal(Reservations[reservation.SaveId], reservation);
            return Task.CompletedTask;
        }

        public Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation reservation,
            V8SequentialObject item, ReadOnlyMemory<byte> ciphertext, CancellationToken ct)
        {
            BeforeStage?.Invoke(item);
            Assert.Equal(Reservations[reservation.SaveId], reservation);
            Assert.Equal(item.CiphertextLength, ciphertext.Length);
            Assert.Equal(item.CiphertextSha256, Convert.ToHexString(SHA256.HashData(ciphertext.Span)));
            MaxStageBytes = Math.Max(MaxStageBytes, ciphertext.Length);
            var key = (reservation.SaveId, item.Ordinal);
            var attempts = ExactStageAttempts.GetValueOrDefault(key) + 1;
            ExactStageAttempts[key] = attempts;
            if (Staged.TryGetValue(key, out var prior))
                Assert.True(prior.AsSpan().SequenceEqual(ciphertext.Span));
            else
                Staged.Add(key, ciphertext.ToArray());
            if (item.Ordinal == DropOrdinal && attempts == 1)
                throw new V8SequentialUnknownResultException(); // Simulate a lost success reply, not a spoofed payload.
            return Task.FromResult(new V8SequentialStageReceipt(reservation.SaveId, item));
        }

        public Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent commit, CancellationToken ct)
        {
            var reservation = commit.Reservation;
            Assert.Equal(Reservations[reservation.SaveId], reservation);
            CommitAttempts[reservation.SaveId] = CommitAttempts.GetValueOrDefault(reservation.SaveId) + 1;
            var wire = JsonSerializer.SerializeToUtf8Bytes(commit);
            if (_committedFrames.TryGetValue(reservation.SaveId, out var exact))
            {
                Assert.Equal(exact, wire);
                return Task.FromResult(new V8SequentialCommitReceipt(reservation.SaveId, reservation.Target));
            }
            Assert.Equal(Current?.Reservation.Target.ContentGeneration ?? 0, reservation.PreviousGeneration);
            Assert.Equal((reservation.Length + reservation.PlainChunkBytes - 1) / reservation.PlainChunkBytes,
                commit.Objects.Count);
            Assert.NotNull(V8ConferredFileVerification.VerifyMetadata(reservation.Target, pin, card,
                commit.OwnerProof, commit.EncryptedMetadata));
            for (int ordinal = 0; ordinal < commit.Objects.Count; ordinal++)
            {
                var item = commit.Objects[ordinal];
                Assert.Equal(ordinal, item.Ordinal);
                var stored = Staged[(reservation.SaveId, ordinal)];
                Assert.Equal(item.CiphertextLength, stored.Length);
                Assert.Equal(item.CiphertextSha256, Convert.ToHexString(SHA256.HashData(stored)));
            }
            _committedFrames.Add(reservation.SaveId, wire);
            Current = commit;
            if (DropFinalizeReply)
            {
                DropFinalizeReply = false;
                throw new V8SequentialUnknownResultException();
            }
            return Task.FromResult(new V8SequentialCommitReceipt(reservation.SaveId, reservation.Target));
        }
    }

    private sealed class GeneratedInput(long length, int seed) : Stream
    {
        private long _position;
        internal int MaxReadRequest { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> destination)
        {
            MaxReadRequest = Math.Max(MaxReadRequest, destination.Length);
            int count = (int)Math.Min(destination.Length, length - _position);
            for (int i = 0; i < count; i++) destination[i] = unchecked((byte)((_position + i) * 31 + seed));
            _position += count;
            return count;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(destination.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
