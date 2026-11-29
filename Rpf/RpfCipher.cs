// SPDX-License-Identifier: GPL-3.0-only
// Adapted from game-archive-stream's RPF9 transform and Two-Play/openRAGE.
using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using static Scarlett.RpfCatalog;

namespace Scarlett;

internal sealed class RpfCipher {
    private const string SupportedHash = "E95020B2FA4A721DB3DF59FDECF75621730AC559D8835252F6C3B658D5A08993";
    private sealed record Key(uint[] Words, byte[] Last);
    private sealed record Transform(byte[] First, uint[] Middle, Dictionary<uint,Key> Keys);
    private readonly Transform metadata, counter;
    private readonly byte[] headerIv;

    private RpfCipher(Func<long,int,byte[]> readRegion) {
        metadata = new(readRegion(0x146036f30, 4096), Words(readRegion(0x146037f30, 16384)), new());
        counter = new(readRegion(0x146040f30, 4096), Words(readRegion(0x146041f30, 16384)), new());
        headerIv = readRegion(0x1462fd470, 16);
        byte[] registry = readRegion(0x1466e5900, 24 * 24);
        for (int at = 0; at < registry.Length; at += 24) {
            if (U32(registry, at) != 0x02000000) continue;
            if (U64(registry, at + 16) != 0x10f4) throw new InvalidDataException("Unexpected RPF9 key record length.");
            byte[] blob = readRegion(checked((long)U64(registry, at + 8)), 0x10f4);
            Transform? target = U32(blob, 0) switch { 0x4e3b9b8e => metadata, 0x2718ce5d => counter, _ => null };
            if (target != null) target.Keys.Add(U32(registry, at + 4), new(Words(blob.AsSpan(4, 240)), blob[244..]));
            CryptographicOperations.ZeroMemory(blob);
            }
        }

    private static uint[] Words(ReadOnlySpan<byte> bytes) {
        var result = new uint[bytes.Length / 4];
        for (int i = 0; i < result.Length; i++) result[i] = U32(bytes, i * 4);
        return result;
        }

    internal static RpfCipher Load(Action check) {
        string? path = Environment.GetEnvironmentVariable("MNX_RPF9_EXECUTABLE");
        if (string.IsNullOrWhiteSpace(path)) throw new NotSupportedException("Encrypted RPF9 data requires the supported executable path in MNX_RPF9_EXECUTABLE.");
        using var file = File.OpenRead(path);
        if (file.Length != 120181760) throw new NotSupportedException("Unsupported RPF9 executable build.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[65536];
        int n;
        while ((n = file.Read(buffer)) > 0) { check(); hash.AppendData(buffer, 0, n); }
        if (Convert.ToHexString(hash.GetHashAndReset()) != SupportedHash) throw new NotSupportedException("Unsupported RPF9 executable build.");
        file.Position = 0;
        using var pe = new PEReader(file, PEStreamOptions.LeaveOpen);
        var headers = pe.PEHeaders;
        ulong imageBase = headers.PEHeader?.ImageBase ?? throw new InvalidDataException("Invalid RPF9 executable header.");
        byte[] ReadRegion(long address, int length) {
            long rva = checked(address - (long)imageBase);
            foreach (var section in headers.SectionHeaders) {
                long relative = rva - section.VirtualAddress;
                if (relative < 0 || relative + length > section.SizeOfRawData) continue;
                file.Position = checked(section.PointerToRawData + relative);
                byte[] data = new byte[length];
                file.ReadExactly(data);
                return data;
                }
            throw new InvalidDataException("RPF9 key region is outside the supplied executable.");
            }
        return new(ReadRegion);
        }

    private static void TransformBlock(Transform transform, Key key, ReadOnlySpan<byte> input, Span<byte> output, int step) {
        Span<uint> state = stackalloc uint[4], next = stackalloc uint[4];
        for (int col = 0; col < 4; col++) {
            uint value = 0;
            for (int k = 0; k < 4; k++) {
                int i = col * 4 + k;
                value = (value << 8) | transform.First[i * 256 + input[i]];
                }
            state[col] = value ^ key.Words[col];
            }
        for (int round = 1; round <= 13; round++) {
            for (int col = 0; col < 4; col++) {
                int b = (col + step) & 3, c = (col + 2) & 3, d = (col - step) & 3;
                next[col] = transform.Middle[col * 1024 + (byte)(state[col] >> 24)] ^
                    transform.Middle[b * 1024 + 256 + (byte)(state[b] >> 16)] ^
                    transform.Middle[c * 1024 + 512 + (byte)(state[c] >> 8)] ^
                    transform.Middle[d * 1024 + 768 + (byte)state[d]] ^ key.Words[round * 4 + col];
                }
            next.CopyTo(state);
            }
        for (int i = 0; i < 16; i++) {
            int k = i & 3, col = ((i >> 2) + step * k) & 3;
            output[i] = key.Last[i * 256 + (byte)(state[col] >> (24 - 8 * k))];
            }
        }

    private void DecryptCbc(Span<byte> bytes, uint id, Span<byte> iv, Action check) {
        if (bytes.Length % 16 != 0 || !metadata.Keys.TryGetValue(id, out Key? key)) throw new InvalidDataException("Invalid RPF9 metadata key or CBC span.");
        Span<byte> plain = stackalloc byte[16];
        for (int at = 0; at < bytes.Length; at += 16) {
            if ((at & 65535) == 0) check();
            var block = bytes.Slice(at, 16);
            TransformBlock(metadata, key, block, plain, -1);
            for (int i = 0; i < 16; i++) plain[i] ^= iv[i];
            block.CopyTo(iv);
            plain.CopyTo(block);
            }
        }

    internal void DecodeHeader(byte[] header, Action check) {
        if (header[46] != 9) throw new NotSupportedException($"Unsupported RPF9 metadata selector {header[46]}.");
        int count = U16(header, 26);
        int blob = 64 + Align(count * 8, 16);
        int end = checked(blob + (int)U32(header, 28)), split = checked((int)U32(header, 8));
        int prefix = checked(end - (int)U32(header, 48));
        if (prefix < blob || split < end || split > header.Length) throw new InvalidDataException("Invalid RPF9 CBC header boundaries.");
        Span<byte> iv = stackalloc byte[16];
        headerIv.CopyTo(iv);
        DecryptCbc(header.AsSpan(64, prefix - 64), 0x10000001, iv, check);
        for (int i = 0; i < count; i++) {
            int at = 64 + 8 * i;
            if (U16(header, at) != 1) continue;
            int descriptor = checked(blob + (int)U32(header, at + 4));
            if (descriptor > prefix - 22 || U16(header, descriptor + 4) != 16) throw new InvalidDataException("Invalid RPF9 CBC descriptor.");
            uint key = U32(header, descriptor);
            var originalIv = header.AsSpan(descriptor + 6, 16);
            originalIv.CopyTo(iv);
            DecryptCbc(header.AsSpan(prefix, split - prefix), key, iv, check);
            originalIv.CopyTo(iv);
            DecryptCbc(header.AsSpan(split), key, iv, check);
            return;
            }
        throw new InvalidDataException("Missing RPF9 CBC descriptor.");
        }

    internal void ApplyCounter(uint id, UInt128 iv, long position, Span<byte> data) {
        if (!counter.Keys.TryGetValue(id, out Key? key)) throw new InvalidDataException("Missing RPF9 counter-mode key.");
        UInt128 block = iv + (ulong)(position / 16);
        int skip = (int)(position % 16);
        Span<byte> input = stackalloc byte[16], mask = stackalloc byte[16];
        while (!data.IsEmpty) {
            BinaryPrimitives.WriteUInt128BigEndian(input, block++);
            TransformBlock(counter, key, input, mask, 1);
            int take = Math.Min(data.Length, 16 - skip);
            for (int i = 0; i < take; i++) data[i] ^= mask[i + skip];
            data = data[take..];
            skip = 0;
            }
        }
    }

internal sealed class RpfPattern {
    private readonly RpfCipher cipher;
    private readonly uint key;
    private readonly UInt128 iv;
    private readonly long head, run, gap, tail;

    internal RpfPattern(RpfCipher cipher, ReadOnlySpan<byte> record, long length) {
        if (record.Length < 56 || U16(record, 4) != 17) throw new NotSupportedException("Unsupported RPF9 member encryption descriptor.");
        this.cipher = cipher;
        key = U32(record, 0);
        iv = BinaryPrimitives.ReadUInt128BigEndian(record[6..]);
        head = U32(record, 24);
        run = U32(record, 32);
        gap = U32(record, 40);
        long tailLength = U32(record, 48);
        if (((head | run | gap | tailLength) & 15) != 0) throw new InvalidDataException("Invalid RPF9 counter-mode interval.");
        tail = Math.Max(0, length - tailLength);
        }

    internal void Apply(long at, Span<byte> data) {
        while (!data.IsEmpty) {
            bool encrypted;
            long end;
            if (at < head) { encrypted = true; end = head; }
            else if (at >= tail) { encrypted = true; end = long.MaxValue; }
            else if (run + gap == 0) { encrypted = false; end = tail; }
            else {
                long phase = (at - head) % (run + gap);
                encrypted = phase < run;
                end = Math.Min(tail, at + (encrypted ? run : run + gap) - phase);
                }
            int take = (int)Math.Min(data.Length, end - at);
            if (encrypted) cipher.ApplyCounter(key, iv, at, data[..take]);
            at += take;
            data = data[take..];
            }
        }
    }
