using static Scarlett.NtfsBinary;
using static Scarlett.NtfsRecords;

namespace Scarlett;

internal sealed class NtfsIndex {
    internal sealed record Key(string Name, long Reference, byte[] Filename) {
        internal int EntrySize => Align8(16 + Filename.Length);
    }
    private sealed record Page(List<Key> Keys, List<int>? Children);
    private readonly List<Page> pages = [];
    internal int Count => pages.Count;
    internal long BlockLcn, BitmapLcn;
    internal readonly byte[] Bitmap;

    internal NtfsIndex(List<Key> keys) {
        // Each separator lives in exactly one node. Children split the open
        // intervals on either side of their parent's separator.
        List<int>? children = null;
        while (keys.Count != 0) {
            int maxEntry = keys.Max(k => k.EntrySize) + (children == null ? 0 : 8);
            int capacity = (Cluster - 64 - 24) / maxEntry;
            int groups = keys.Count / (capacity + 1) + 1;
            // Equivalently ceil((keys.Count + 1) / (capacity + 1)).
            int available = keys.Count - (groups - 1);
            int start = 0;
            List<Key> nextKeys = [];
            List<int> nextChildren = [];
            for (int group = 0; group < groups; group++) {
                int n = available / groups + (group < available % groups ? 1 : 0);
                nextChildren.Add(pages.Count);
                pages.Add(new(keys.GetRange(start, n), children?.GetRange(start, n+1)));
                start += n;
                if (group + 1 < groups) nextKeys.Add(keys[start++]);
            }
            keys = nextKeys;
            children = nextChildren;
        }
        Bitmap = new byte[Align8((Count + 7)/8)];
        for (int i = 0; i < Count; i++) Bitmap[i/8] |= (byte)(1 << (i%8));
    }

    internal void AddAttributes(List<byte[]> attrs, int id) {
        bool external = Count > 0;
        byte[] root = new byte[external ? 56 : 48];
        W32(root, 0, 0x30);
        W32(root, 4, 1);
        W32(root, 8, Cluster);
        root[12] = 1;
        IndexHeader(root, 16, 16, root.Length - 16, root.Length - 16, external);
        EndEntry(root.AsSpan(32), external ? Count - 1 : null);
        attrs.Add(Resident(0x90, id, root, "$I30"));
        if (!external) {
            return;
        }
        attrs.Add(Allocation(0xa0, id + 1, BlockLcn, (long)Count * Cluster, "$I30"));
        attrs.Add(BitmapLcn != 0
            ? Allocation(0xb0, id + 2, BitmapLcn, Bitmap.Length, "$I30")
            : Resident(0xb0, id + 2, Bitmap, "$I30"));
    }

    private static void IndexHeader(Span<byte> buffer, int at, int start, int used, int allocated, bool children) {
        W32(buffer, at, start);
        W32(buffer, at+4, used);
        W32(buffer, at+8, allocated);
        buffer[at+12] = children ? (byte)1 : (byte)0;
    }

    private static void EndEntry(Span<byte> entry, int? child) {
        W16(entry, 8, child.HasValue ? 24 : 16);
        W16(entry, 12, child.HasValue ? 3 : 2);
        if (child.HasValue) W64(entry, 16, child.Value);
    }

    internal byte[] Block(int vcn) {
        Page page = pages[vcn];
        byte[] block = new byte[Cluster];
        "INDX"u8.CopyTo(block);
        W16(block, 4, 40);
        W16(block, 6, 9);
        W64(block, 16, vcn);
        W16(block, 40, 1);
        bool branches = page.Children != null;
        int pos = 64;
        for (int i = 0; i < page.Keys.Count; i++) {
            Key key = page.Keys[i];
            int len = key.EntrySize + (branches ? 8 : 0);
            W64(block, pos, key.Reference);
            W16(block, pos + 8, len);
            W16(block, pos + 10, key.Filename.Length);
            W16(block, pos + 12, branches ? 1 : 0);
            key.Filename.CopyTo(block, pos + 16);
            if (branches) W64(block, pos + len - 8, page.Children![i]);
            pos += len;
        }
        EndEntry(block.AsSpan(pos), branches ? page.Children![^1] : null);
        pos += branches ? 24 : 16;
        IndexHeader(block, 24, 40, pos - 24, Cluster - 24, branches);
        Fixup(block, true);
        return block;
    }
}
