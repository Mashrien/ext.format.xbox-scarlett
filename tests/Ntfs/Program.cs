using System.Diagnostics;
using Scarlett;
using static Scarlett.NtfsBinary;

sealed class NtfsTests
{
    private static readonly Action Check = () => { };
    private static readonly byte[] Payload = Enumerable.Range(0, 200_000).Select(i => (byte)(i * 71 % 251)).ToArray();

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }

    private static void VerifyPayload(ArchiveView view)
    {
        var member = view.Members.Single(m => m.Path == "nested/another/Café.bin");
        using var stream = member.OpenRead();
        foreach (int at in new[] { 0, 4093, 175065, Payload.Length - 9 })
        {
            byte[] actual = new byte[9];
            stream.Position = at;
            stream.ReadExactly(actual);
            Require(actual.AsSpan().SequenceEqual(Payload.AsSpan(at, actual.Length)), "seek across a data run");
        }
        Require(view.Members.Single(m => m.Path == "empty directory").IsDirectory, "explicit empty directory");
    }

    private static byte[] MakeImage()
    {
        var members = new List<Member>
        {
            new("nested/another/Café.bin", Payload.Length, () => new MemoryStream(Payload)),
            new("empty directory", 0, () => Stream.Null, true),
            new("long/" + new string('x', 255), 0, () => Stream.Null),
            new("empty.txt", 0, () => Stream.Null)
        };
        for (int n = 0; n < 200; n++) members.Add(new($"many/{n:D4}.txt", 0, () => Stream.Null));
        using var volume = new MemoryStream();
        NtfsFormat.Write(volume, members, Check);
        var view = NtfsFormat.Open(volume, Check);
        Require(view.CanRewrite && view.Members.Count == 208, "authored catalogue");
        VerifyPayload(view);
        return volume.ToArray();
    }

    private static uint Crc32(byte[] bytes, int count)
    {
        uint crc = uint.MaxValue;
        for (int i = 0; i < count; i++)
        {
            crc ^= bytes[i];
            for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ ((crc & 1) * 0xedb88320u);
        }
        return ~crc;
    }

    private static void Partitions(byte[] volume, bool gpt)
    {
        const int sector = 512, first = 64;
        byte[] disk = new byte[volume.Length + (first + 2)*sector];
        int sectors = disk.Length/sector;
        W16(disk, 510, 0xaa55);
        disk[450] = gpt ? (byte)0xee : (byte)7;
        W32(disk, 454, gpt ? 1 : first);
        W32(disk, 458, gpt ? sectors-1 : volume.Length/sector);
        if (gpt)
        {
            byte[] h = new byte[sector], table = new byte[128];
            "EFI PART"u8.CopyTo(h);
            W32(h, 8, 0x10000); W32(h, 12, 92);
            W64(h, 24, 1); W64(h, 32, sectors-1); W64(h, 40, first); W64(h, 48, sectors-3);
            W64(h, 72, 2); W32(h, 80, 1); W32(h, 84, 128);
            table[0] = 1; W64(table, 32, first); W64(table, 40, first + volume.Length/sector - 1);
            W32(h, 88, Crc32(table, table.Length)); W32(h, 16, Crc32(h, 92));
            h.CopyTo(disk, sector); table.CopyTo(disk, sector*2);
        }
        volume.CopyTo(disk, first * sector);
        using var source = new MemoryStream(disk);
        var view = NtfsFormat.Open(source, Check);
        Require(!view.CanRewrite, "partition layout preservation");
        VerifyPayload(view);
        if (gpt)
        {
            disk[sector*2] ^= 1;
            try { NtfsFormat.Open(source, Check); }
            catch (InvalidDataException) { return; }
            throw new Exception("GPT CRC mismatch accepted");
        }
    }

    private static void ChangedMetadata(byte[] image) {
        byte[] copy = image.ToArray();
        copy[96] ^= 1;
        // Copy the altered boot sector into its on-disk mirror.
        copy.AsSpan(0, 512).CopyTo(copy.AsSpan(copy.Length - 512));
        copy.AsSpan(NtfsFormat.Digest, 32).Clear();
        int metadata = checked((int)I64(copy, NtfsFormat.PrefixLength));
        byte[] digest = System.Security.Cryptography.SHA256.HashData(copy.AsSpan(0, metadata));
        digest.CopyTo(copy, NtfsFormat.Digest);
        using MemoryStream source = new(copy);
        Require(!NtfsFormat.Open(source, Check).CanRewrite, "foreign metadata with a recomputed stamp");
    }

    private static void TestStreamAttributes(byte[] image)
    {
        using var source = new MemoryStream(image.ToArray());
        int mft = checked((int)I64(image, 48) * 4096);
        int at = mft + 64 * 1024;
        byte[] file;
        while (true) {
            file = image.AsSpan(at, 1024).ToArray();
            Fixup(file);
            byte[] attr = Attributes(file).Single(a => U32(a, 0) == 0x30);
            Span<byte> name = ResidentValue(attr);
            if (Utf16.GetString(name.Slice(66, name[64] * 2)) == "Café.bin") break;
            at += 1024;
        }
        var attrs = Attributes(file);
        var data = attrs.Single(a => U32(a, 0) == 0x80);
        void Save()
        {
            var copy = NtfsRecords.Pack(file.ToArray(), attrs);
            source.Position = at;
            source.Write(copy);
        }
        Stream Open()
        {
            var view = NtfsFormat.Open(source, Check);
            Require(!view.CanRewrite, "foreign metadata change");
            return view.Members.Single(m => m.Path.EndsWith("Café.bin")).OpenRead();
        }
        W64(data, 56, 1024);
        Save();
        using (var uninitialized = Open())
        {
            byte[] actual = new byte[64];
            uninitialized.Position = 1000;
            uninitialized.ReadExactly(actual);
            Require(actual.AsSpan(0,24).SequenceEqual(Payload.AsSpan(1000,24)) &&
                !actual.AsSpan(24).ContainsAnyExcept((byte)0), "uninitialized DATA tail");
        }
        W64(data, 56, Payload.Length);
        W16(data, 12, 0x8000);
        int runs = U16(data, 32);
        data[runs] = 1;
        data[runs+1] = checked((byte)Units(Payload.Length, 4096));
        data[runs+2] = 0;
        Save();
        using (var sparse = Open())
        {
            byte[] actual = new byte[128];
            sparse.Position = 4093;
            sparse.ReadExactly(actual);
            Require(!actual.AsSpan().ContainsAnyExcept((byte)0), "sparse DATA zeros");
        }
        W16(data, 12, 1);
        Save();
        try { using var compressed = Open(); }
        catch (NotSupportedException) { return; }
        throw new Exception("compressed data was exposed");
    }

    private static void FragmentedExtents() {
        const int cluster = 4096;
        byte[] bytes = new byte[cluster * 6];
        bytes.AsSpan(cluster * 4, cluster).Fill(0x11);
        bytes.AsSpan(cluster * 2, cluster).Fill(0x22);
        bytes.AsSpan(cluster, cluster).Fill(0x33);
        using MemoryStream disk = new(bytes);
        byte[] first = new byte[80], tail = new byte[72];
        foreach (byte[] attr in new[] { first, tail }) {
            attr[8] = 1;
            W16(attr, 32, 64);
        }
        W64(first, 24, 1);
        W64(first, 48, 3 * cluster);
        W64(first, 56, 3 * cluster);
        // First extent visits clusters four and two. The second LCN delta is negative.
        new byte[] { 0x11, 1, 4, 0x11, 1, 0xfe, 0 }.CopyTo(first, 64);
        W64(tail, 16, 2);
        W64(tail, 24, 2);
        new byte[] { 0x11, 1, 1, 0 }.CopyTo(tail, 64);
        using Stream input = new NtfsData(disk, [tail, first], cluster, bytes.Length).Open();
        byte[] actual = new byte[cluster * 2 + 2];
        input.Position = cluster - 1;
        int count = input.Read(actual);
        Require(count == actual.Length - 1 && actual[0] == 0x11 &&
            !actual.AsSpan(1, cluster).ContainsAnyExcept((byte)0x22) &&
            !actual.AsSpan(cluster + 1, cluster).ContainsAnyExcept((byte)0x33),
            "backward LCN delta and fragmented DATA across attribute extents");
    }

    private static byte[] Run(string exe, params string[] args)
    {
        var start = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var proc = Process.Start(start) ?? throw new IOException(exe);
        var err = proc.StandardError.ReadToEndAsync();
        using var stdout = new MemoryStream();
        proc.StandardOutput.BaseStream.CopyTo(stdout);
        proc.WaitForExit();
        var stderr = err.GetAwaiter().GetResult();
        if (proc.ExitCode != 0) throw new Exception(exe + " failed: " + stderr);
        return stdout.ToArray();
    }

    private static void Interoperability(byte[] volume)
    {
        var tmp = Directory.CreateTempSubdirectory("scarlett-ntfs-test-");
        try
        {
            string img = Path.Combine(tmp.FullName, "authored.img"), large = Path.Combine(tmp.FullName, "large");
            File.WriteAllBytes(img, volume);
            File.WriteAllBytes(large, Payload);
            Run("ntfsresize", "--info", "--force", img);
            Run("ntfsfix", "-n", img);
            Require(Run("ntfscat", img, "/nested/another/Café.bin").AsSpan().SequenceEqual(Payload), "ntfscat data");
            var files = System.Text.Encoding.UTF8.GetString(Run("ntfsls", "-p", "/many", img)).Split('\n');
            Require(Enumerable.Range(0, 200).All(n => files.Contains($"{n:D4}.txt")), "ntfsls multi-block index");
            Run("ntfscp", img, large, "/new.bin");
            using (var changed = File.OpenRead(img))
                Require(!NtfsFormat.Open(changed, Check).CanRewrite, "foreign ntfscp mutation");

            string foreign = Path.Combine(tmp.FullName, "foreign.img"), small = Path.Combine(tmp.FullName, "small");
            using (var output = File.Create(foreign)) output.SetLength(8*1024*1024);
            File.WriteAllText(small, "resident");
            Run("mkntfs", "-F", "-Q", "-q", foreign);
            Run("ntfscp", foreign, large, "/large.bin");
            Run("ntfscp", foreign, small, "/Café.txt");
            using var input = File.OpenRead(foreign);
            var view = NtfsFormat.Open(input, Check);
            Require(!view.CanRewrite && view.Members.Count == 2, "foreign NTFS");
            foreach (var member in view.Members)
            {
                using var s = member.OpenRead();
                byte[] actual = new byte[member.Length];
                s.ReadExactly(actual);
                Require(actual.AsSpan().SequenceEqual(member.Path == "large.bin" ? Payload : "resident"u8), member.Path);
            }
        }
        finally { tmp.Delete(true); }
    }

    public static void Main(string[] args)
    {
        byte[] img = MakeImage();
        Partitions(img, false);
        Partitions(img, true);
        TestStreamAttributes(img);
        ChangedMetadata(img);
        FragmentedExtents();
        if (args.Contains("--interop")) Interoperability(img);
        Console.WriteLine("NTFS tests passed" + (args.Contains("--interop") ? " including ntfs-3g interoperability" : ""));
    }
}
