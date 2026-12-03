// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Scarlett;

// XVD disk offsets are relative to the virtual drive. BAT entries address
// physical pages relative to the XVC descriptor, even on a non-XVC image.
internal sealed class XvdDisk : Stream {
    private readonly FileStream file;
    private readonly XvdLayout layout;
    private readonly XvcRegion[] regions;
    private readonly Dictionary<string, byte[]> keys = new(StringComparer.Ordinal);
    private readonly byte[]? diskKey;
    private readonly uint[]? bat;
    private readonly long prefixLength;
    private long position;

    internal XvdDisk(FileStream file, XvdLayout layout, XvcDescriptor? descriptor, Action check) {
        this.file = file;
        this.layout = layout;
        regions = descriptor?.Regions ?? [];
        foreach (XvcRegion region in regions) {
            if (region.End <= layout.BatOffset) {
                continue;
                }
            if (!region.Present) {
                throw new NotSupportedException($"XVC region {region.Id} is absent.");
                }
            XvdLayout.CheckRange(file.Length, region.Start, region.End - region.Start);
            if (region.KeyVariable is string name && !keys.ContainsKey(name)) {
                keys.Add(name, ReadKey(name) ?? throw MissingKey(name));
                }
            }
        if (layout.Encrypted && !layout.IsXvc) {
            diskKey = ResolveDiskKey(layout.Header);
            }
        if (!layout.IsDynamic) {
            XvdLayout.CheckRange(file.Length, layout.DiskOffset, Length);
            return;
            }

        long count = XvdLayout.DivideUp(Length, XvdLayout.BlockSize);
        if (count * 4 > layout.BatLength) {
            throw new InvalidDataException("XVD BAT is shorter than the virtual disk.");
            }
        if (count > 4_194_304) {
            throw new NotSupportedException("XVD BAT exceeds the 16 MiB limit.");
            }
        bat = new uint[(int)count];
        uint firstAllocatedPage = uint.MaxValue;
        Span<byte> page = stackalloc byte[XvdLayout.PageSize];
        int batIndex = 0;
        while (batIndex < bat.Length) {
            check();
            int entriesOnPage = Math.Min(page.Length / 4, bat.Length - batIndex);
            ReadPhysical(layout.BatOffset + batIndex * 4L, page[..(entriesOnPage * 4)]);
            for (int entryIndex = 0; entryIndex < entriesOnPage; entryIndex++) {
                uint entry = XvdLayout.U32(page, entryIndex * 4);
                firstAllocatedPage = Math.Min(firstAllocatedPage, entry);
                bat[batIndex] = entry;
                batIndex++;
                }
            }
        if (firstAllocatedPage != uint.MaxValue) {
            long allocatedStart = BlockOffset(firstAllocatedPage);
            prefixLength = allocatedStart - layout.DiskOffset;
            }
        else {
            long metadataLength = layout.DiskOffset - layout.UserOffset;
            long partialBlock = metadataLength % XvdLayout.BlockSize;
            prefixLength = (XvdLayout.BlockSize - partialBlock) % XvdLayout.BlockSize;
            }
        if (prefixLength < 0 || prefixLength >= XvdLayout.BlockSize) {
            throw new InvalidDataException("Invalid static prefix in dynamic XVD.");
            }
        prefixLength = Math.Min(prefixLength, Length);
        XvdLayout.CheckRange(file.Length, layout.DiskOffset, prefixLength);
        long remaining = Length - prefixLength;
        for (int i = 0; remaining > 0; i++) {
            if ((i & 4095) == 0) {
                check();
                }
            if (bat[i] != uint.MaxValue) {
                XvdLayout.CheckRange(file.Length, BlockOffset(bat[i]), Math.Min(remaining, XvdLayout.BlockSize));
                }
            remaining -= XvdLayout.BlockSize;
            }
        }

    private long BlockOffset(uint entry) => layout.DescriptorOffset + entry * (long)XvdLayout.PageSize;

    private static byte[]? ReadKey(string name) {
        string? value = Environment.GetEnvironmentVariable(name);
        if (value == null) {
            return null;
            }
        byte[] key = new byte[32];
        OperationStatus status = Convert.FromHexString(value.AsSpan(), key, out _, out int written);
        if (value.Length != 64 || status != OperationStatus.Done || written != key.Length) {
            throw new InvalidDataException($"{name} must contain 64 hexadecimal digits.");
            }
        return key;
        }

    private static NotSupportedException MissingKey(string name) =>
        new NotSupportedException($"Encrypted content requires a caller-supplied key in {name}.");

    private static byte[] ResolveDiskKey(byte[] header) {
        if (ReadKey("SCARLETT_XVD_CIK") is byte[] cik) {
            return cik;
            }
        string name = "SCARLETT_XVD_ODK_" + XvdLayout.U32(header, 0x49c).ToString(CultureInfo.InvariantCulture);
        byte[] odk = ReadKey(name) ?? throw MissingKey($"SCARLETT_XVD_CIK or {name}");
        try {
            using Aes aes = Aes.Create();
            aes.Key = odk;
            return aes.DecryptEcb(header.AsSpan(0x34c, 32), PaddingMode.None);
            }
        finally {
            CryptographicOperations.ZeroMemory(odk);
            }
        }

    // First range whose end lies beyond offset. Gaps are ordinary plaintext.
    private int NextRegion(long offset) {
        int low = 0;
        int high = regions.Length;
        while (low < high) {
            int middle = low + (high - low) / 2;
            if (regions[middle].End <= offset) {
                low = middle + 1;
                }
            else {
                high = middle;
                }
            }
        return low;
        }

    private void ReadPhysical(long offset, Span<byte> target) {
        int index = NextRegion(offset);
        while (!target.IsEmpty) {
            int count = target.Length;
            byte[]? key = diskKey;
            long start = layout.UserOffset;
            uint id = 1;
            if (index < regions.Length) {
                XvcRegion region = regions[index];
                if (offset < region.Start) {
                    count = (int)Math.Min(count, region.Start - offset);
                    }
                else {
                    count = (int)Math.Min(count, region.End - offset);
                    if (!region.Present) {
                        throw new InvalidDataException($"XVC region {region.Id} is absent.");
                        }
                    if (region.KeyVariable is string name) {
                        key = keys[name];
                        }
                    start = region.Start;
                    id = region.Id;
                    if (region.End - offset == count) {
                        index++;
                        }
                    }
                }
            if (key == null) {
                XvdLayout.ReadAt(file, offset, target[..count]);
                }
            else {
                ReadEncrypted(offset, target[..count], key, id, start);
                }
            offset += count;
            target = target[count..];
            }
        }

    private void ReadEncrypted(long offset, Span<byte> target, byte[] key, uint id, long start) {
        using XvdXts xts = new XvdXts(key);
        byte[] page = new byte[XvdLayout.PageSize];
        Span<byte> tweak = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(tweak[4..], id);
        layout.Header.AsSpan(0x220, 8).CopyTo(tweak[8..]);
        while (!target.IsEmpty) {
            int within = (int)(offset % XvdLayout.PageSize);
            long pageOffset = offset - within;
            XvdLayout.ReadAt(file, pageOffset, page);
            BinaryPrimitives.WriteUInt32LittleEndian(tweak, layout.ReadDataUnit(file, pageOffset, start));
            xts.Decrypt(page, tweak);
            int count = Math.Min(target.Length, page.Length - within);
            page.AsSpan(within, count).CopyTo(target);
            target = target[count..];
            offset += count;
            }
        }

    public override int Read(Span<byte> buffer) {
        int count = (int)Math.Min(buffer.Length, Math.Max(0, Length - Position));
        Span<byte> target = buffer[..count];
        while (!target.IsEmpty) {
            long physical = layout.DiskOffset + position;
            int bytesToRead = target.Length;
            if (bat != null) {
                if (position < prefixLength) {
                    bytesToRead = (int)Math.Min(bytesToRead, prefixLength - position);
                    }
                else {
                    long relative = position - prefixLength;
                    int within = (int)(relative % XvdLayout.BlockSize);
                    uint entry = bat[relative / XvdLayout.BlockSize];
                    physical = entry == uint.MaxValue ? -1 : BlockOffset(entry) + within;
                    bytesToRead = Math.Min(bytesToRead, XvdLayout.BlockSize - within);
                    }
                }
            if (physical < 0) {
                target[..bytesToRead].Clear();
                }
            else {
                ReadPhysical(physical, target[..bytesToRead]);
                }
            position += bytesToRead;
            target = target[bytesToRead..];
            }
        return count;
        }

    public override int Read(byte[] b, int offset, int count) => Read(b.AsSpan(offset, count));
    public override long Length => layout.DriveLength;
    public override long Position {
        get => position;
        set => position = value >= 0 ? value : throw new IOException("Negative disk position.");
        }
    public override long Seek(long offset, SeekOrigin origin) {
        Position = origin switch {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => checked(position + offset),
            SeekOrigin.End => checked(Length + offset),
            _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
        return Position;
        }
    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

// AES-XTS with the XVD key order (tweak half first). Bulk ECB processes the
// entire page after applying its per-block masks.
internal sealed class XvdXts : IDisposable {
    private readonly Aes tweakCipher = Aes.Create();
    private readonly Aes dataCipher = Aes.Create();
    private readonly byte[] masks = new byte[XvdLayout.PageSize];

    internal XvdXts(byte[] key) {
        tweakCipher.SetKey(key.AsSpan(0, 16));
        dataCipher.SetKey(key.AsSpan(16, 16));
        }

    internal void Decrypt(Span<byte> blocks, ReadOnlySpan<byte> tweak) {
        if (blocks.IsEmpty || blocks.Length % 16 != 0 || blocks.Length > masks.Length) {
            throw new ArgumentException("Expected whole AES blocks within one XVD page.");
            }
        Span<byte> mask = masks.AsSpan(0, blocks.Length);
        tweakCipher.EncryptEcb(tweak, mask[..16], PaddingMode.None);
        for (int i = 16; i < mask.Length; i += 16) {
            ulong lo = BinaryPrimitives.ReadUInt64LittleEndian(mask[(i - 16)..]);
            ulong hi = BinaryPrimitives.ReadUInt64LittleEndian(mask[(i - 8)..]);
            BinaryPrimitives.WriteUInt64LittleEndian(mask[i..], (lo << 1) ^ ((hi >> 63) * 0x87));
            BinaryPrimitives.WriteUInt64LittleEndian(mask[(i + 8)..], (hi << 1) | (lo >> 63));
            }
        XorInPlace(blocks, mask);
        dataCipher.DecryptEcb(blocks, blocks, PaddingMode.None);
        XorInPlace(blocks, mask);
        }

    internal static void XorInPlace(Span<byte> data, ReadOnlySpan<byte> mask) {
        if (data.Length != mask.Length) {
            throw new ArgumentException("XOR data and mask must have equal lengths.");
            }
        ref byte dataStart = ref MemoryMarshal.GetReference(data);
        ref byte maskStart = ref MemoryMarshal.GetReference(mask);
        int offset = 0;
        // Unaligned loads support sliced spans. Each loop stays within both spans;
        // explicit widths cap this kernel at 256 bits even on AVX-512 machines.
        if (Vector256.IsHardwareAccelerated) {
            for (; offset <= data.Length - Vector256<byte>.Count; offset += Vector256<byte>.Count) {
                Vector256<byte> dataVector = Vector256.LoadUnsafe(ref dataStart, (nuint)offset);
                Vector256<byte> maskVector = Vector256.LoadUnsafe(ref maskStart, (nuint)offset);
                Vector256.Xor(dataVector, maskVector).StoreUnsafe(ref dataStart, (nuint)offset);
                }
            }
        if (Vector128.IsHardwareAccelerated) {
            for (; offset <= data.Length - Vector128<byte>.Count; offset += Vector128<byte>.Count) {
                Vector128<byte> dataVector = Vector128.LoadUnsafe(ref dataStart, (nuint)offset);
                Vector128<byte> maskVector = Vector128.LoadUnsafe(ref maskStart, (nuint)offset);
                Vector128.Xor(dataVector, maskVector).StoreUnsafe(ref dataStart, (nuint)offset);
                }
            }
        // Tiny inputs, trailing bytes and CPUs without SIMD share the scalar path.
        for (; offset < data.Length; offset++) {
            data[offset] ^= mask[offset];
            }
        }

    public void Dispose() {
        tweakCipher.Dispose();
        dataCipher.Dispose();
        CryptographicOperations.ZeroMemory(masks);
        }
    }
