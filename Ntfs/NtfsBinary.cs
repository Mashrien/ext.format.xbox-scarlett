using System.Buffers.Binary;
using System.Text;

namespace Scarlett;

internal static class NtfsBinary {
    internal static readonly UnicodeEncoding Utf16 = new(false, false, true);
    internal static ushort U16(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt16LittleEndian(b[at..]);
    internal static uint U32(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt32LittleEndian(b[at..]);
    internal static long I64(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadInt64LittleEndian(b[at..]);
    internal static void W16(Span<byte> b, int at, int n) => BinaryPrimitives.WriteUInt16LittleEndian(b[at..], checked((ushort)n));
    internal static void W32(Span<byte> b, int at, long n) => BinaryPrimitives.WriteUInt32LittleEndian(b[at..], checked((uint)n));
    internal static void W64(Span<byte> b, int at, long n) => BinaryPrimitives.WriteInt64LittleEndian(b[at..], n);
    internal static int Align8(int n) => checked((n + 7) & ~7);
    internal static long Units(long size, int unit) => size == 0 ? 0 : checked(1 + (size - 1) / unit);
    internal static InvalidDataException Bad(string what) => new("Invalid NTFS " + what);
    internal static void ReadAt(Stream source, long position, Span<byte> buffer) {
        lock (source) {
            source.Position = position;
            source.ReadExactly(buffer);
        }
    }

    internal static void Fixup(Span<byte> record, bool writing = false) {
        int table = U16(record, 4), count = U16(record, 6);
        if (count != record.Length / 512 + 1 || table < 8 || (table & 1) != 0 || table + count * 2 > 510)
            throw Bad("update sequence array");
        ushort tag = U16(record, table);
        for (int i = 1; i < count; i++) {
            int trailer = i * 512 - 2;
            if (writing) {
                W16(record, table + i * 2, U16(record, trailer));
                W16(record, trailer, tag);
            }
            else {
                if (U16(record, trailer) != tag) {
                    throw Bad("sector trailer");
                }
                W16(record, trailer, U16(record, table + i * 2));
            }
        }
    }

    internal static List<byte[]> Attributes(byte[] record) {
        if (!record.AsSpan(0, 4).SequenceEqual("FILE"u8)) {
            throw Bad("file record signature");
        }
        int offset = U16(record, 20), used = checked((int)U32(record, 24));
        if (offset < 42 || (offset & 7) != 0 || used > record.Length || used < offset + 4) {
            throw Bad("file record size");
        }
        List<byte[]> attributes = [];
        while (offset <= used - 4) {
            if (U32(record, offset) == uint.MaxValue) {
                return attributes;
            }
            if (used - offset < 16) {
                throw Bad("truncated attribute header");
            }
            int size = checked((int)U32(record, offset + 4));
            if (size < 24 || size % 8 != 0 || size > used - offset) {
                throw Bad("attribute size");
            }
            Span<byte> attr = record.AsSpan(offset, size);
            if (attr[8] > 1 || (attr[8] == 1 && size < 64)) {
                throw Bad("attribute header");
            }
            int minimum = attr[8] == 0 ? 24 : 64;
            if (attr[9] != 0 && (U16(attr, 10) < minimum || 2 * attr[9] > size - U16(attr, 10))) {
                throw Bad("attribute name offset");
            }
            if (attr[8] == 0 && (U16(attr, 20) < minimum || U32(attr, 16) > size - U16(attr, 20))) {
                throw Bad("resident value bounds");
            }
            attributes.Add(attr.ToArray());
            offset += size;
        }
        throw Bad("end of file record");
    }

    internal static Span<byte> ResidentValue(byte[] attr) {
        if (attr[8] != 0) {
            throw Bad("resident attribute");
        }
        return attr.AsSpan(U16(attr, 20), checked((int)U32(attr, 16)));
    }

    internal const long RecordMask = (1L << 48) - 1;
    internal static long Reference(int number, int seq = 1) => ((long)seq << 48) | (uint)number;
}
