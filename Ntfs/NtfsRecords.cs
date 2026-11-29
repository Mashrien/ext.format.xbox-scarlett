using static Scarlett.NtfsBinary;

namespace Scarlett;

internal static class NtfsRecords {
    internal const int Cluster = 4096, RecordSize = 1024;
    internal const long Epoch = 116444736000000000L;

    internal static byte[] Resident(uint type, int instance, byte[] value, string name = "") {
        int dataAt = Align8(24 + name.Length * 2);
        byte[] attr = new byte[Align8(dataAt + value.Length)];
        Header(attr, type, instance, name, 24);
        W32(attr, 16, value.Length);
        W16(attr, 20, dataAt);
        attr[22] = type == 0x30 ? (byte)1 : (byte)0;
        value.CopyTo(attr, dataAt);
        return attr;
    }

    internal static byte[] Allocation(uint type, int instance, long lcn, long length, string name = "", bool sparse = false) {
        long clusters = Units(length, Cluster);
        int lengthBytes = Width(clusters, false), offsetBytes = sparse ? 0 : Width(lcn, true);
        int run = Align8(64 + 2 * name.Length);
        byte[] attr = new byte[Align8(run + lengthBytes + offsetBytes + 2)];
        Header(attr, type, instance, name, 64);
        attr[8] = 1;
        W64(attr, 24, clusters - 1);
        W16(attr, 32, run);
        W64(attr, 40, checked(clusters * Cluster));
        W64(attr, 48, length);
        W64(attr, 56, sparse ? 0 : length);
        attr[run++] = (byte)(lengthBytes | offsetBytes << 4);
        for (int i = 0; i < lengthBytes; i++, clusters >>= 8) attr[run++] = (byte)clusters;
        for (int i = 0; i < offsetBytes; i++, lcn >>= 8) attr[run++] = (byte)lcn;
        return attr;
    }

    private static void Header(byte[] attr, uint type, int instance, string name, int nameOffset) {
        W32(attr, 0, type);
        W32(attr, 4, attr.Length);
        attr[9] = checked((byte)name.Length);
        W16(attr, 10, nameOffset);
        W16(attr, 14, instance);
        Utf16.GetBytes(name.AsSpan(), attr.AsSpan(nameOffset));
    }

    private static int Width(long value, bool signed) {
        int size = 1;
        for (; value >= (signed ? 128 : 256); value >>= 8) size++;
        return size;
    }

    internal static byte[] Filename(string name, long parent, bool directory, long length) {
        byte[] value = new byte[66 + 2 * name.Length];
        W64(value, 0, parent);
        for (int at = 8; at <= 32; at += 8) W64(value, at, Epoch);
        W64(value, 40, checked(Units(length, Cluster) * Cluster));
        W64(value, 48, length);
        W32(value, 56, directory ? 0x10000000 : 0x20);
        value[64] = checked((byte)name.Length);
        value[65] = 1; // Win32 long name
        Utf16.GetBytes(name.AsSpan(), value.AsSpan(66));
        return value;
    }

    internal static byte[] Standard(bool dir) {
        byte[] value = new byte[72];
        for (int i = 0; i < 32; i += 8) W64(value, i, Epoch);
        W32(value, 32, dir ? 0 : 0x20);
        W32(value, 52, 0x100); // existing descriptor in the seed volume's $Secure
        return Resident(0x10, 0, value);
    }

    internal static byte[] FileRecord(int number, bool used, bool directory, List<byte[]> attributes) {
        byte[] file = new byte[RecordSize];
        "FILE"u8.CopyTo(file);
        W16(file, 4, 48);
        W16(file, 6, 3);
        W16(file, 16, 1);
        W16(file, 18, used ? 1 : 0);
        W16(file, 20, 56);
        W16(file, 22, (used ? 1 : 0) | (directory ? 2 : 0));
        W32(file, 28, RecordSize);
        W32(file, 44, number);
        W16(file, 48, 1);
        return Pack(file, attributes);
    }

    internal static byte[] Pack(byte[] file, List<byte[]> attributes) {
        int pos = U16(file, 20), nextId = 0;
        file.AsSpan(pos).Clear();
        foreach (byte[] attr in attributes) {
            if (pos + attr.Length + 8 > RecordSize) {
                throw new NotSupportedException("NTFS attributes exceed one file record");
            }
            attr.CopyTo(file, pos);
            nextId = Math.Max(nextId, U16(attr, 14) + 1);
            pos += attr.Length;
        }
        W32(file, pos, uint.MaxValue);
        W32(file, 24, pos + 8);
        W16(file, 40, nextId);
        Fixup(file, true);
        return file;
    }
}
