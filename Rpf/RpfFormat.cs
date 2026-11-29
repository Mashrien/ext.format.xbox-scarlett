// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using static Scarlett.RpfCatalog;

namespace Scarlett;

internal static class RpfFormat {
    private static readonly ConditionalWeakTable<Member,RpfName> NativeNames = new();

    internal static void PreserveIdentity(Member original, Member replacement) {
        if (original.Path == replacement.Path && NativeNames.TryGetValue(original, out RpfName? identity))
            NativeNames.AddOrUpdate(replacement, identity);
        }

    internal static Member? FindByHash(IEnumerable<Member> members, string path) {
        RpfName typed = RpfName.FromPath(path);
        RpfName full = typed.Type == 255 ? typed : RpfName.FromPath(path, false);
        Member? found = null;
        foreach (Member member in members) {
            if (!NativeNames.TryGetValue(member, out RpfName? name) || !name.Matches(typed, full)) continue;
            if (found != null) throw new InvalidDataException("Ambiguous RPF9 filename hash match.");
            found = member;
            }
        return found;
        }

    internal static ArchiveView Open(FileStream file, Action check) {
        file.Position = 0;
        Span<byte> fixedPart = stackalloc byte[64];
        file.ReadExactly(fixedPart);
        if (!fixedPart[..4].SequenceEqual("9FPR"u8)) throw new InvalidDataException("Invalid RPF9 signature.");
        uint extent = U32(fixedPart, 4);
        if (extent < 64 || extent > HeaderLimit || extent > file.Length) throw new InvalidDataException("Invalid RPF9 header extent.");
        byte[] header = new byte[extent];
        fixedPart.CopyTo(header);
        file.ReadExactly(header.AsSpan(64));
        var material = new Lazy<RpfCipher>(() => RpfCipher.Load(check));
        if (header[46] != 0) {
            if (header[46] != 9) throw new NotSupportedException($"Unsupported RPF9 metadata selector {header[46]}.");
            material.Value.DecodeHeader(header, check);
            }
        var catalog = new RpfCatalog(header);
        var paths = RpfPathIndex.Read(file, catalog, header.Length, check);
        var members = new List<Member>(catalog.Count + paths.Directories.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool editable = catalog.PlainTables;
        var ranges = new List<(long Start, long End)>();
        for (int i = 0; i < catalog.Count; i++) {
            check();
            int slot = i;
            var p = catalog.GetPayload(slot, paths.Offset);
            var name = catalog.Name(slot, p.Type);
            string path = paths.Resolve(slot, ref name);
            if (!seen.Add(path)) throw new InvalidDataException("Duplicate RPF9 path.");
            var member = new Member(path, p.Length, () => OpenMember(file, catalog, slot, p, material, check));
            NativeNames.Add(member, name);
            members.Add(member);
            editable &= p.Kind == Raw && p.Layout == 0 && p.Stored == Align16(p.Length);
            if (editable && p.Stored > 0) ranges.Add((p.Offset, p.Offset + p.Stored));
            }
        foreach (string path in paths.Directories) {
            if (!seen.Add(path)) throw new InvalidDataException("Duplicate RPF9 directory.");
            members.Add(new(path, 0, () => Stream.Null, true));
            }
        // Opaque trailers, transforms, resource flags and unknown columns require
        // their original writer. Rebuilding those as plain files would lose metadata.
        if (editable) {
            long next = extent;
            ranges.Sort();
            foreach (var range in ranges) {
                if (range.Start != next) { editable = false; break; }
                next = range.End;
                }
            editable &= paths.Offset == next;
            }
        return new(members, editable);
        }

    private static Stream OpenMember(FileStream file, RpfCatalog catalog, int slot, Payload p, Lazy<RpfCipher> material, Action check) {
        int prefix = p.Kind == Resource && p.Stored != 0 ? 16 : 0;
        long stored = p.Stored - prefix;
        if (stored < 0) throw new InvalidDataException("Truncated RPF9 resource prefix.");
        var descriptor = catalog.Record(Encryption, slot, 56);
        var pattern = descriptor.IsEmpty ? null : new RpfPattern(material.Value, descriptor, stored);
        return new RpfMemberStream(file, p.Offset + prefix, p.Length, catalog.Segments(slot, p, stored), pattern, check);
        }

    private static void Put32(Span<byte> bytes, int at, long value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes[at..], checked((uint)value));

    private static void Descriptor(byte[] header, int at, ulong tag, int count, int offset, ushort stride) {
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(at), tag);
        Put32(header, at + 8, count);
        Put32(header, at + 12, offset);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(at + 16), stride);
        }

    private static void PutIndex(Span<byte> bytes, int at, int width, int slot, bool present = true) {
        if (!present) { bytes.Slice(at, width).Fill(255); return; }
        if (width == 1) bytes[at] = (byte)slot;
        else if (width == 2) BinaryPrimitives.WriteUInt16LittleEndian(bytes[at..], (ushort)slot);
        else Put32(bytes, at, slot);
        }

    private static byte[] BuildHeader(IReadOnlyList<Member> files, IReadOnlyList<RpfName> names, Action check) {
        int count = files.Count;
        int width = count <= byte.MaxValue ? 1 : count <= ushort.MaxValue ? 2 : 4;
        const int indices = 64 + 3 * 24;
        int data = Align(indices + count * 2 * width, 8);
        int split = Align(data + count * 20, 16);
        int secondary = Align(split + count * width, 8);
        int extent = Align(secondary + count * 8, 16);
        if (extent > HeaderLimit) throw new NotSupportedException("RPF9 native header exceeds 64 MiB.");
        byte[] header = new byte[extent];
        "9FPR"u8.CopyTo(header);
        Put32(header, 4, extent);
        Put32(header, 8, split);
        header[32] = 3;
        header[34] = 1;
        Put32(header, 36, count);
        header[44] = (byte)width;
        header[45] = 1;
        Descriptor(header, 64, Raw, count, 0, 16);
        Descriptor(header, 88, Hash32, count, count * 16, 4);
        Descriptor(header, 112, Hash64, count, 0, 8);
        long offset = extent;
        for (int i = 0; i < count; i++) {
            check();
            long length = files[i].Length;
            if (length < 0 || length > ((long)uint.MaxValue << 4) || offset >> 4 > uint.MaxValue)
                throw new NotSupportedException("RPF9 raw member size or offset exceeds native fields.");
            var name = names[i];
            PutIndex(header, indices + i * width * 2, width, i);
            PutIndex(header, indices + (i * 2 + 1) * width, width, i, name.Hash32.HasValue);
            PutIndex(header, split + i * width, width, i, name.Hash64.HasValue);
            int raw = data + i * 16;
            long padded = Align16(length);
            Put32(header, raw, padded >> 4);
            Put32(header, raw + 4, offset >> 4);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(raw + 8), (ulong)length);
            header[raw + 14] = name.Type;
            Put32(header, data + count * 16 + i * 4, name.Hash32 ?? 0);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(secondary + i * 8), name.Hash64 ?? 0);
            offset += padded;
            }
        return header;
        }

    internal static void Write(Stream output, IReadOnlyList<Member> members, Action check) {
        if (members.Count > EntryLimit) throw new NotSupportedException("RPF9 member count exceeds the supported limit.");
        var files = new List<Member>();
        var directories = new List<Member>();
        var names = new List<RpfName>();
        var paths = new HashSet<string>(StringComparer.Ordinal);
        var nativeNames = new Dictionary<(byte, uint?, ulong?), bool>();
        foreach (Member member in members) {
            check();
            RpfPathIndex.CheckPath(member.Path);
            if (!paths.Add(member.Path)) throw new InvalidDataException("Duplicate RPF9 path.");
            if (member.IsDirectory) { directories.Add(member); continue; }
            files.Add(member);
            if (!NativeNames.TryGetValue(member, out RpfName? name)) name = RpfName.FromPath(member.Path);
            var key = (name.Type, name.Hash32, name.Hash64);
            bool unresolved = name.UnresolvedSlot.HasValue;
            if (nativeNames.TryGetValue(key, out bool old) && !(old && unresolved))
                throw new InvalidDataException($"Duplicate native RPF9 filename identity for {member.Path}.");
            nativeNames[key] = unresolved;
            names.Add(name);
            }
        output.Write(BuildHeader(files, names, check));
        Span<byte> padding = stackalloc byte[16];
        padding.Clear();
        foreach (Member member in files) {
            check();
            using var source = member.OpenRead();
            Streams.CopyExactly(source, output, member.Length, check);
            output.Write(padding[..(int)(Align16(member.Length) - member.Length)]);
            }
        RpfPathIndex.Write(output, files, names, directories, check);
        }
    }
