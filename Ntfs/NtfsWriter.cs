using System.IO.Compression;
using System.Security.Cryptography;
using static Scarlett.NtfsBinary;
using static Scarlett.NtfsRecords;

namespace Scarlett;

internal sealed class NtfsWriter {
    // Fixed locations in the checked-in, empty, 4 MiB NTFS 3.1 seed.
    private const int SeedClusters = 1024, SeedMft = 4, SeedMirror = 511, SeedBitmap = 135;
    private const int FirstUser = 64;
    private readonly byte[] seed = new byte[SeedClusters * Cluster];
    private readonly Action check;
    private readonly IComparer<string> collation;
    private sealed class Node(string name, Node? parent, bool directory, IComparer<string> comparer) {
        internal int Id;
        internal readonly string Name = name;
        internal readonly Node? Parent = parent;
        internal readonly bool Directory = directory;
        internal readonly SortedDictionary<string, Node> Children = new(comparer);
        internal Member? Source;
        internal NtfsIndex? Index;
        internal long Lcn;
        internal long Length => Source?.Length ?? 0;
        internal long Reference => NtfsBinary.Reference(Id, Id == 5 ? 5 : 1);
        internal byte[] Filename() => NtfsRecords.Filename(Name, Parent!.Reference, Directory, Length);
    }

    private readonly Node root;
    private readonly List<Node> nodes = [];
    private int nodeCount;
    private readonly List<byte[]>[] system = new List<byte[]>[27];
    private readonly byte[][] headers = new byte[27][];
    private readonly Dictionary<int, byte[]> systemNames = [];
    private long next = SeedClusters;
    private long mftLcn;
    private long mftLength;
    private long mftBitmapLcn;
    private long volumeBitmapLcn;
    private long clusters;
    private long dataStart;
    private byte[] mftBitmap = [];
    private byte[] initialClusterBits = [];
    private long bitmapLength;
    private static readonly byte[] Zeros = new byte[Cluster];

    internal NtfsWriter(IReadOnlyList<Member> members, Action check) {
        this.check = check;
        using Stream source = typeof(NtfsWriter).Assembly.GetManifestResourceStream("Scarlett.Ntfs.Seed")
            ?? throw new InvalidOperationException("Missing NTFS seed resource");
        using GZipStream gz = new(source, CompressionMode.Decompress);
        gz.ReadExactly(seed);
        collation = Comparer<string>.Create(CompareNames);
        root = new(".", null, true, collation) { Id = 5 };
        LoadSeedRecords();
        foreach (Member member in members) {
            check();
            Add(member);
        }
        AssignRecordNumbers();
        Plan();
    }

    private int CompareNames(string? x, string? y) {
        if (x == null || y == null) {
            return string.CompareOrdinal(x, y);
        }
        // The seed's $UpCase stream supplies NTFS collation per UTF-16 code unit.
        const int upcase = 201 * Cluster;
        for (int i = 0; i < Math.Min(x.Length, y.Length); i++) {
            int difference = U16(seed, upcase + x[i]*2) - U16(seed, upcase + y[i]*2);
            if (difference != 0) {
                return difference;
            }
        }
        return x.Length.CompareTo(y.Length);
    }

    private void LoadSeedRecords() {
        for (int i = 0; i < headers.Length; i++) {
            byte[] record = seed.AsSpan(SeedMft * Cluster + i * RecordSize, RecordSize).ToArray();
            Fixup(record);
            headers[i] = record;
            system[i] = Attributes(record);
            if (i < 12) systemNames[i] = ResidentValue(system[i].Single(a => U32(a, 0) == 0x30)).ToArray();
        }
    }

    private void Add(Member member) {
        if (member.Path.Length > PluginProtocol.MaxPathCharacters) {
            throw Bad("path exceeds host length limit");
        }
        string[] parts = member.Path.Replace('\\', '/').Split('/');
        if (parts.Length > PluginProtocol.MaxPathDepth) {
            throw Bad("path exceeds host depth limit");
        }
        Node parent = root;
        if (member.Length < 0 || (member.IsDirectory && member.Length != 0)) {
            throw Bad("member length");
        }
        for (int i = 0; i < parts.Length; i++) {
            string name = parts[i];
            if (name.Length is 0 or > 255 || name is "." or ".." || name.EndsWith(' ') || name.EndsWith('.') ||
                name.Any(ch => ch < 32 || "<>:\"|?*".Contains(ch)))
                throw new NotSupportedException("Invalid Win32 NTFS path: " + member.Path);
            _ = Utf16.GetByteCount(name);
            if (parent == root && systemNames.Values.Any(v => CompareNames(DecodeName(v), name) == 0))
                throw Bad("reserved root entry: " + name);
            bool dir = i < parts.Length - 1 || member.IsDirectory;
            if (!parent.Children.TryGetValue(name, out Node? node)) {
                if (nodeCount >= PluginProtocol.MaxEntries) {
                    throw Bad("member count exceeds host limit");
                }
                nodeCount++;
                node = new(name, parent, dir, collation);
                parent.Children.Add(name, node);
            }
            if (dir != node.Directory) {
                throw Bad("conflicting file and directory: " + member.Path);
            }
            if (i == parts.Length - 1) {
                if (node.Source != null) {
                    throw Bad("duplicate member: " + member.Path);
                }
                node.Source = member;
            }
            parent = node;
        }
    }

    private void AssignRecordNumbers() {
        // Traversing the sorted tree gives identical MFT numbers when a UI
        // supplies the same file set in another order or omits implied parents.
        Queue<Node> directories = new();
        directories.Enqueue(root);
        while (directories.TryDequeue(out Node? directory)) {
            foreach (Node node in directory.Children.Values) {
                check();
                node.Id = checked(FirstUser + nodes.Count);
                nodes.Add(node);
                if (node.Directory) directories.Enqueue(node);
            }
        }
    }

    private static string DecodeName(byte[] filename) => Utf16.GetString(filename.AsSpan(66, filename[64]*2));

    private long Allocate(long count) {
        long lcn = next;
        next = checked(next + count);
        return lcn;
    }

    private void Plan() {
        int records = checked(FirstUser + nodes.Count);
        mftLength = (long)records * RecordSize;
        mftLcn = Allocate(Units(mftLength, Cluster));
        mftBitmap = new byte[checked((int)(Units(records, 64) * 8))];
        seed.AsSpan(2*Cluster, 8).CopyTo(mftBitmap);
        for (int i = FirstUser; i < records; i++) mftBitmap[i/8] |= (byte)(1 << (i%8));
        mftBitmapLcn = Allocate(Units(mftBitmap.Length, Cluster));
        foreach (Node dir in Directories()) {
            check();
            List<NtfsIndex.Key> keys = dir.Children.Values.Select(n => new NtfsIndex.Key(n.Name, n.Reference, n.Filename())).ToList();
            if (dir == root) {
                foreach ((int id, byte[] filename) in systemNames) {
                    long reference = Reference(id, U16(headers[id], 16));
                    keys.Add(new(DecodeName(filename), reference, filename));
                }
                keys.Sort((x, y) => CompareNames(x.Name, y.Name));
            }
            NtfsIndex index = new(keys);
            dir.Index = index;
            index.BlockLcn = Allocate(index.Count);
            if (index.Bitmap.Length > 32) index.BitmapLcn = Allocate(Units(index.Bitmap.Length, Cluster));
        }
        long payload = nodes.Where(n => !n.Directory).Sum(n => Units(n.Length, Cluster));
        AllocateDataArea(payload);
        PatchSeed();
    }

    private void AllocateDataArea(long payload) {
        // The volume bitmap describes its own clusters too. Iterate until the
        // required number of bitmap clusters is stable.
        long bitmapClusters = 1;
        while (true) {
            clusters = checked(next + bitmapClusters + payload);
            bitmapLength = checked(Units(clusters, 64) * 8);
            long required = Units(bitmapLength, Cluster);
            if (required == bitmapClusters) {
                break;
            }
            bitmapClusters = required;
        }
        volumeBitmapLcn = Allocate(bitmapClusters);
        dataStart = checked(next * Cluster);
        foreach (Node file in nodes.Where(n => !n.Directory)) {
            file.Lcn = Allocate(Units(file.Length, Cluster));
        }
    }

    private IEnumerable<Node> Directories() {
        yield return root;
        foreach (Node node in nodes) {
            if (node.Directory) yield return node;
        }
    }

    private void PatchSeed() {
        long sectors = checked((clusters + 1) * (Cluster / 512) - 1);
        W64(seed, 40, sectors);
        W64(seed, 48, mftLcn);
        NtfsFormat.Signature.CopyTo(seed.AsSpan(NtfsFormat.Stamp));
        W64(seed, NtfsFormat.PrefixLength, dataStart);
        initialClusterBits = seed.AsSpan(SeedBitmap * Cluster, SeedClusters / 8).ToArray();
        // Free old allocations replaced by the appended tables and indexes.
        foreach (int lcn in new[] { 2, 4, 5, 6, 7, 8, 9, 10, 133, SeedBitmap, 1023 }) {
            initialClusterBits[lcn/8] &= (byte)~(1 << (lcn%8));
            seed.AsSpan(lcn * Cluster, Cluster).Clear();
        }
        ReplaceAllocation(0, 0x80, 1, mftLcn, mftLength);
        ReplaceAllocation(0, 0xb0, 3, mftBitmapLcn, mftBitmap.Length);
        ReplaceAllocation(6, 0x80, 1, volumeBitmapLcn, bitmapLength);
        int bad = system[8].FindIndex(a => U32(a, 0) == 0x80 && a[9] != 0);
        system[8][bad] = Allocation(0x80, 1, 0, checked(clusters * Cluster), "$Bad", true);
        system[5].RemoveAll(a => U32(a, 0) >= 0x90);
        root.Index!.AddAttributes(system[5], 3);
        for (int i = 0; i < headers.Length; i++) {
            headers[i] = Pack(headers[i], system[i]);
            if (i < 4) headers[i].CopyTo(seed, SeedMirror * Cluster + i * RecordSize);
        }
    }

    private void ReplaceAllocation(int file, uint type, int id, long lcn, long length) {
        List<byte[]> attrs = system[file];
        attrs[attrs.FindIndex(a => U32(a, 0) == type)] = Allocation(type, id, lcn, length);
        if (type != 0x80) {
            return;
        }
        W64(systemNames[file], 40, checked(Units(length, Cluster) * Cluster));
        W64(systemNames[file], 48, length);
        systemNames[file].CopyTo(ResidentValue(attrs.Single(a => U32(a, 0) == 0x30)));
    }

    internal long MetadataLength => dataStart;

    internal byte[] WriteMetadata(Stream? output) {
        long position = 0;
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Metadata(byte[] bytes) {
            check();
            output?.Write(bytes);
            hash.AppendData(bytes);
            position = checked(position + bytes.Length);
        }
        void Pad() {
            int count = (int)((Cluster - position % Cluster) % Cluster);
            output?.Write(Zeros.AsSpan(0, count));
            position += count;
            hash.AppendData(Zeros, 0, count);
        }
        Metadata(seed);
        for (int i = 0; i < FirstUser; i++)
            Metadata(i < headers.Length ? headers[i] : FileRecord(i, false, false, []));
        foreach (Node node in nodes) Metadata(BuildRecord(node));
        Pad();
        Metadata(mftBitmap);
        Pad();
        foreach (Node dir in Directories()) {
            NtfsIndex index = dir.Index!;
            for (int i = 0; i < index.Count; i++) Metadata(index.Block(i));
            if (index.BitmapLcn != 0) {
                Metadata(index.Bitmap);
                Pad();
            }
        }
        // All appended clusters are used. Padding bits beyond the volume are
        // reserved, as required by NTFS. Only the seed has free clusters.
        byte[] bitmapBlock = new byte[Cluster];
        Array.Fill(bitmapBlock, (byte)0xff);
        initialClusterBits.CopyTo(bitmapBlock, 0);
        for (long pos = 0; pos < bitmapLength; pos += Cluster) {
            int n = (int)Math.Min(Cluster, bitmapLength - pos);
            check();
            output?.Write(bitmapBlock, 0, n);
            position += n;
            hash.AppendData(bitmapBlock, 0, n);
            if (pos == 0) Array.Fill(bitmapBlock, (byte)0xff);
        }
        Pad();
        if (position != dataStart) {
            throw new InvalidOperationException("Incorrect NTFS metadata allocation");
        }
        return hash.GetHashAndReset();
    }

    internal void Write(Stream output) {
        output.SetLength(0);
        output.Position = 0;
        byte[] digest = WriteMetadata(output);
        output.Position = NtfsFormat.Digest;
        output.Write(digest);
        output.Position = dataStart;
        foreach (Node node in nodes) {
            check();
            if (node.Directory || node.Length == 0) {
                continue;
            }
            using Stream input = node.Source!.OpenRead();
            Streams.CopyExactly(input, output, node.Length, check);
            int padding = (int)((Cluster - node.Length % Cluster) % Cluster);
            output.Write(Zeros.AsSpan(0, padding));
        }
        output.Write(Zeros.AsSpan(0, Cluster - 512));
        output.Write(seed, 0, 512); // backup boot sector
    }

    private static byte[] BuildRecord(Node node) {
        List<byte[]> attrs = [Standard(node.Directory), Resident(0x30, 1, node.Filename())];
        if (node.Directory) node.Index!.AddAttributes(attrs, 2);
        else if (node.Length == 0) attrs.Add(Resident(0x80, 2, []));
        else attrs.Add(Allocation(0x80, 2, node.Lcn, node.Length));
        return FileRecord(node.Id, true, node.Directory, attrs);
    }
}
