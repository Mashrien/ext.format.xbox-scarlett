using static Scarlett.NtfsBinary;

namespace Scarlett;

internal static class NtfsPartitions {
    internal sealed record Partition(long Start, long Length, int Number);

    internal static List<Partition> Find(Stream disk) {
        byte[] boot = new byte[512];
        if (disk.Length < 512) {
            throw Bad("disk length");
        }
        ReadAt(disk, 0, boot);
        if (IsNtfs(boot)) {
            return [new(0, disk.Length, 0)];
        }
        if (U16(boot, 510) != 0xaa55) {
            throw Bad("boot signature");
        }
        List<Partition> result = [];
        for (int slot = 0; slot < 4; slot++) {
            int at = 446 + 16 * slot;
            byte type = boot[at + 4];
            if (type == 0) {
                continue;
            }
            if (type == 0xee) {
                return Gpt(disk);
            }
            if (type is 0x05 or 0x0f or 0x85) {
                throw new NotSupportedException("Extended MBR partitions");
            }
            if (boot[at] is not (0 or 0x80)) {
                throw Bad("MBR boot indicator");
            }
            Add(disk, result, U32(boot, at + 8) * 512L, U32(boot, at + 12) * 512L, slot + 1);
        }
        return result;
    }

    private static bool IsNtfs(ReadOnlySpan<byte> boot) => boot.Slice(3, 8).SequenceEqual("NTFS    "u8) && U16(boot, 510) == 0xaa55;

    private static void Add(Stream disk, List<Partition> result, long start, long length, int number) {
        if (start < 512 || length < 512 || start > disk.Length - length) {
            throw Bad("partition range");
        }
        Span<byte> boot = stackalloc byte[512];
        ReadAt(disk, start, boot);
        if (IsNtfs(boot)) result.Add(new(start, length, number));
    }

    private static List<Partition> Gpt(Stream disk) {
        foreach (int sector in new[] { 512, 4096 }) {
            if (disk.Length < sector * 2) {
                continue;
            }
            byte[] header = new byte[sector];
            ReadAt(disk, sector, header);
            if (!header.AsSpan(0, 8).SequenceEqual("EFI PART"u8)) {
                continue;
            }
            int size = checked((int)U32(header, 12));
            uint expected = U32(header, 16);
            W32(header, 16, 0);
            if (size < 92 || size > sector || U32(header, 8) != 0x10000 || I64(header, 24) != 1 ||
                U32(header, 20) != 0 || Crc32(header.AsSpan(0, size)) != expected)
                throw Bad("GPT header");
            long first = I64(header, 40), last = I64(header, 48), backup = I64(header, 32);
            long lba = I64(header, 72);
            int count = checked((int)U32(header, 80)), entrySize = checked((int)U32(header, 84));
            if (first < 2 || first > last || last >= backup || backup >= disk.Length / sector ||
                count is <= 0 or > 4096 || entrySize is < 128 or > 4096 || entrySize % 128 != 0 ||
                lba < 2 || lba >= first || Units(count * (long)entrySize, sector) > first - lba)
                throw Bad("GPT layout");
            byte[] table = new byte[count * entrySize];
            ReadAt(disk, checked(lba * sector), table);
            if (Crc32(table) != U32(header, 88)) {
                throw Bad("GPT partition array CRC");
            }
            List<Partition> result = [];
            for (int i = 0; i < count; i++) {
                Span<byte> entry = table.AsSpan(i * entrySize, entrySize);
                if (!entry[..16].ContainsAnyExcept((byte)0)) {
                    continue;
                }
                long start = I64(entry, 32), end = I64(entry, 40);
                if (start < first || start > end || end > last) {
                    throw Bad("GPT partition range");
                }
                Add(disk, result, checked(start * sector), checked((end - start + 1) * sector), i + 1);
            }
            return result;
        }
        throw Bad("protective MBR without GPT");
    }

    private static uint Crc32(ReadOnlySpan<byte> data) {
        uint crc = uint.MaxValue;
        foreach (byte value in data) {
            crc ^= value;
            for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ ((crc & 1) * 0xedb88320u);
        }
        return ~crc;
    }
}
