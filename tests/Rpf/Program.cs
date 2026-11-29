using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Scarlett;

static class Program {
    static void Require(bool condition, string detail) {
        if (!condition) throw new Exception(detail);
        }
    static Member FileMember(string path, byte[] data) => new(path, data.Length, () => new MemoryStream(data));
    static void Check() { }
    static void U32(byte[] bytes, int at, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(at), value);
    static void U64(byte[] bytes, int at, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(at), value);
    static byte[] Read(Member member) {
        using Stream data = member.OpenRead();
        using var result = new MemoryStream();
        data.CopyTo(result, 7);
        return result.ToArray();
        }
    static void CheckWrite(string path) {
        byte[] hello = "hello"u8.ToArray();
        using (var output = File.Create(path))
            RpfFormat.Write(output, [FileMember("Folder/Hello.txt", hello), FileMember("Models/Thing.zdr", "world"u8.ToArray()), new("empty", 0, () => Stream.Null, true)], Check);
        using var file = File.OpenRead(path);
        var view = RpfFormat.Open(file, Check);
        Require(view.CanRewrite && view.Members.Count == 3 && view.Members[2].IsDirectory && view.Members[2].Path == "empty", "Round-trip directory");
        Require(view.Members[0].Path == "Folder/Hello.txt" && Read(view.Members[0]).SequenceEqual(hello), "Round-trip file");
        Require(RpfFormat.FindByHash(view.Members, "models/thing.#dr") == view.Members[1], "Lookup by native alias");
        Require(RpfName.FromPath("Models/Thing.zdr") == RpfName.FromPath("MODELS/THING.#DR"), "Typed alias");
        Require(RpfName.FromPath("Models/Thing.ydr").Type == 255, "Unregistered family");
        // Values and payloads independently verified with the Rust inspect and
        // stream_rpf examples against this writer's two native slots.
        Require(RpfName.FromPath("Folder/Hello.txt") == new RpfName(255, 235097977, 7855014548258776490), "Native raw filename vector");
        Require(RpfName.FromPath("Models/Thing.zdr") == new RpfName(2, 1259645447, 8118129491682998564), "Native typed filename vector");
        try {
            RpfFormat.Write(Stream.Null, [FileMember("Models/Thing.zdr", []), FileMember("models/thing.#dr", [])], Check);
            throw new Exception("Accepted alias collision");
            }
        catch (InvalidDataException) { }
        }
    static byte[] Packed(byte[] source, bool zlib) {
        using var result = new MemoryStream();
        using (Stream codec = zlib ? new ZLibStream(result, CompressionLevel.Optimal, true) : new DeflateStream(result, CompressionLevel.Optimal, true))
            codec.Write(source);
        return result.ToArray();
        }
    static void Descriptor(byte[] b, int at, ulong tag, uint offset, byte stride) {
        U64(b, at, tag);
        U32(b, at + 8, 1);
        U32(b, at + 12, offset);
        b[at + 16] = stride;
        }
    static byte[] Header(int size, int extent, byte tables) {
        var b = new byte[size];
        "9FPR"u8.CopyTo(b);
        U32(b, 4, (uint)extent);
        U32(b, 8, (uint)extent);
        b[32] = tables;
        U32(b, 36, 1);
        b[44] = 1;
        b[45] = 1;
        return b;
        }
    static void CheckRaw(string path) {
        byte[] expected = Enumerable.Repeat((byte)77, 250).ToArray();
        byte[] packed = Packed(expected, false);
        int stored = (packed.Length + 15) & ~15;
        var bytes = Header(128 + stored, 128, 1);
        Descriptor(bytes, 64, 0x4eaa16dd829995bc, 0, 16);
        U32(bytes, 96, (uint)(stored / 16));
        U32(bytes, 100, 8);
        U32(bytes, 104, 250);
        bytes[110] = 255;
        bytes[111] = 1;
        packed.CopyTo(bytes, 128);
        File.WriteAllBytes(path, bytes);
        using (var source = File.OpenRead(path)) {
            var view = RpfFormat.Open(source, Check);
            Require(!view.CanRewrite && Read(view.Members.Single()).SequenceEqual(expected), "Raw DEFLATE");
            }
        Array.Resize(ref bytes, bytes.Length + 16);
        U32(bytes, 96, (uint)(stored / 16 + 1));
        File.WriteAllBytes(path, bytes);
        RejectCorrupt(path, "Excess raw DEFLATE padding");
        }

    static void RejectCorrupt(string path, string label) {
        try {
            using var file = File.OpenRead(path);
            Read(RpfFormat.Open(file, Check).Members[0]);
            throw new Exception(label + " accepted");
            }
        catch (InvalidDataException) { }
        }

    static ulong Chunk(int format, int decoded, int stored, bool zlib, int offset) {
        ulong codec = zlib ? 3UL : 0UL;
        ulong padded = (ulong)((stored + 15) & ~15);
        ulong pad = padded - (ulong)stored;
        return format switch {
            2 => (uint)(decoded / 16) | ((padded / 16) << 32) | (pad << 58) | (codec << 62),
            3 => (uint)((65536 - decoded) & 65535) | ((ulong)((65536 - stored) & 65535) << 16) | ((ulong)(offset / 16) << 32) | (codec << 60),
            4 => (uint)decoded | (padded << 24) | (pad << 52) | (codec << 56),
            _ => throw new Exception()
            };
        }
    static void CheckResource(string path, int format) {
        byte[] first = Enumerable.Repeat((byte)'a', 32).ToArray();
        byte[] second = "0123456789abcdef"u8.ToArray();
        byte[] packed = Packed(first, true);
        int padded = (packed.Length + 15) & ~15;
        const int extent = 176;
        var bytes = Header(extent + 32 + padded, extent, 2);
        Descriptor(bytes, 64, 0xba180afb232d1b4b, 0, 18);
        Descriptor(bytes, 88, 0xe0c12d7a5d4884c5, 24, 8);
        U32(bytes, 120, 32);
        U32(bytes, 124, 16);
        U32(bytes, 128, (uint)(2 + padded / 16));
        U32(bytes, 132, extent / 16);
        bytes[136] = 2;
        U32(bytes, 144, 8);
        bytes[148] = 2;
        bytes[150] = 8;
        bytes[151] = (byte)format;
        U64(bytes, 152, Chunk(format, 32, packed.Length, true, 0));
        U64(bytes, 160, Chunk(format, 16, 16, false, padded));
        bytes.AsSpan(extent, 16).Fill(0x99);
        packed.CopyTo(bytes, extent + 16);
        second.CopyTo(bytes, extent + 16 + padded);
        File.WriteAllBytes(path, bytes);
        using (var file = File.OpenRead(path)) {
            var view = RpfFormat.Open(file, Check);
            byte[] expected = first.Concat(second).ToArray();
            Require(!view.CanRewrite && Read(view.Members[0]).SequenceEqual(expected), $"Resource chunk format {format}");
            using Stream random = view.Members[0].OpenRead();
            byte[] probe = new byte[5];
            foreach (int at in new[] { 39, 22, 28, 4, 32 }) {
                random.Position = at;
                random.ReadExactly(probe);
                Require(probe.AsSpan().SequenceEqual(expected.AsSpan(at, 5)), $"Chunk seek ({format}, {at})");
                }
            }
        bytes[extent + 16 + packed.Length - 1] ^= 1;
        File.WriteAllBytes(path, bytes);
        RejectCorrupt(path, "Bad zlib checksum");
        bytes[extent + 16 + packed.Length - 1] ^= 1;
        U64(bytes, 152, Chunk(format, 32, packed.Length + 1, true, 0));
        File.WriteAllBytes(path, bytes);
        RejectCorrupt(path, "Surplus zlib byte");
        U64(bytes, 152, Chunk(format, 32, packed.Length - 1, true, 0));
        File.WriteAllBytes(path, bytes);
        RejectCorrupt(path, "Truncated zlib trailer");
        }

    // A clear foreign raw slot has no path dictionary. Replacing it must retain
    // its type and both native hash words even after the input stream closes.
    static void CheckForeignRewrite(string path) {
        var bytes = Header(176, 160, 2);
        Descriptor(bytes, 64, 0x4eaa16dd829995bc, 0, 16);
        Descriptor(bytes, 88, 0x73bcb72dce74f11f, 16, 8);
        U32(bytes, 120, 1);
        U32(bytes, 124, 10);
        U32(bytes, 128, 1);
        bytes[134] = 112;
        U64(bytes, 136, 0xffff00ffff00ffff);
        bytes[160] = 50;
        File.WriteAllBytes(path, bytes);
        Member old;
        using (var input = File.OpenRead(path)) {
            var original = RpfFormat.Open(input, Check);
            Require(original.CanRewrite, "Plain foreign archive should be editable");
            old = original.Members.Single();
            }
        var replacement = FileMember(old.Path, [51]);
        RpfFormat.PreserveIdentity(old, replacement);
        using (var output = File.Create(path)) RpfFormat.Write(output, [FileMember("new", []), replacement], Check);
        using var file = File.OpenRead(path);
        var member = RpfFormat.Open(file, Check).Members[1];
        Require(member.Path == old.Path && Read(member).SequenceEqual(new byte[] { 51 }), "Stable foreign identity");
        byte[] written = File.ReadAllBytes(path);
        var catalog = new RpfCatalog(written[..(int)RpfCatalog.U32(written, 4)]);
        var native = catalog.Name(1, catalog.GetPayload(1, written.Length).Type);
        Require(native.Type == 112 && native.Hash32 == null && native.Hash64 == 0xffff00ffff00ffff, "Original hash columns");
        }

    static void CheckWidth(string path, int count, byte width) {
        var files = Enumerable.Range(0, count).Select(i => FileMember($"f{i}.txt", [])).ToArray();
        using (var output = File.Create(path)) RpfFormat.Write(output, files, Check);
        using var input = File.OpenRead(path);
        input.Position = 44;
        Require(input.ReadByte() == width, "Native cell width");
        var opened = RpfFormat.Open(input, Check);
        Require(opened.CanRewrite && opened.Members.Count == count && opened.Members[^1].Path == files[^1].Path, "Native width round trip");
        }

    static void CheckManifest(string path) {
        using var json = JsonDocument.Parse(File.ReadAllBytes(path));
        string Resolve(string value) => Path.GetFullPath(value, Path.GetDirectoryName(Path.GetFullPath(path))!);
        Environment.SetEnvironmentVariable("MNX_RPF9_EXECUTABLE", Resolve(json.RootElement.GetProperty("executable").GetString()!));
        int members = 0, samples = 0;
        foreach (var group in json.RootElement.GetProperty("samples").EnumerateArray().GroupBy(s => s.GetProperty("archive").GetString()!)) {
            using var file = File.OpenRead(Resolve(group.Key));
            var view = RpfFormat.Open(file, Check);
            Require(!view.CanRewrite, "Transformed archive should be read-only");
            members += view.Members.Count;
            if (json.RootElement.TryGetProperty("lookups", out var lookups)) {
                foreach (var entry in lookups.EnumerateArray()) {
                    if (entry.GetProperty("archive").GetString() == group.Key)
                        Require(RpfFormat.FindByHash(view.Members, entry.GetProperty("path").GetString()!) != null, "Known-path lookup");
                    }
                }
            foreach (var sample in group) {
                using var source = view.Members[sample.GetProperty("slot").GetInt32()].OpenRead();
                string digest = Convert.ToHexString(SHA256.HashData(source));
                Require(digest.Equals(sample.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase), "Private sample hash mismatch");
                samples++;
                }
            }
        Console.WriteLine($"Private RPF9 verification passed for {samples} SHA-256 samples, {members} listed members.");
        }

    static int Main(string[] args) {
        string dir = Directory.CreateTempSubdirectory("scarlett-rpf9-").FullName;
        try {
            string path = Path.Combine(dir, "test.rpf");
            CheckWrite(path);
            if (args is ["--emit", var destination]) File.Copy(path, destination);
            CheckRaw(path);
            foreach (int format in new[] { 2, 3, 4 }) CheckResource(path, format);
            CheckForeignRewrite(path);
            CheckWidth(path, 256, 2);
            CheckWidth(path, 65536, 4);
            if (args is ["--manifest", var manifest]) CheckManifest(manifest);
            Console.WriteLine("RPF9 writer, plain/DEFLATE/resource readers, zlib checksum, hash aliases, and foreign replacement passed.");
            return 0;
            }
        finally { Directory.Delete(dir, true); }
        }
    }
