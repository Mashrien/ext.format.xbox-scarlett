// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using static Scarlett.RpfCatalog;

namespace Scarlett;

// Native RPF9 identifies files by hash. This optional footer keeps original spelling
// and empty directories outside the native header and payloads in new archives.
internal sealed class RpfPathIndex {
    private static ReadOnlySpan<byte> Magic => "MNX-RPF9-PATHS\0\u0001"u8;
    private const int FooterSize = 24;
    private readonly List<string> directories = new();
    private readonly (string? Path, int Slot)[] paths;
    internal IReadOnlyList<string> Directories => directories;
    internal long Offset { get; }
    internal bool HasFooter { get; }

    private RpfPathIndex(long offset, int count, bool hasFooter) {
        Offset = offset;
        paths = hasFooter ? new (string?, int)[count] : [];
        HasFooter = hasFooter;
        }

    internal static void CheckPath(string path) {
        if (ArchivePaths.Entry(path) != path)
            throw new InvalidDataException("Invalid archive-relative RPF9 path.");
        }

    private static int ReadInt(ReadOnlySpan<byte> data, ref int at) {
        if (at > data.Length - 4) throw new InvalidDataException("Truncated RPF9 path index.");
        int value = BinaryPrimitives.ReadInt32LittleEndian(data[at..]);
        at += 4;
        return value;
        }

    private static string DecodePath(ReadOnlySpan<byte> data, ref int at, int bytes) {
        if (bytes <= 0 || bytes > data.Length - at) throw new InvalidDataException("Invalid RPF9 path length.");
        string path = RpfName.Utf8.GetString(data.Slice(at, bytes));
        CheckPath(path);
        at += bytes;
        return path;
        }

    internal static RpfPathIndex Read(FileStream file, RpfCatalog catalog, int headerLength, Action check) {
        int count = catalog.Count;
        Span<byte> footer = stackalloc byte[FooterSize];
        file.Position = file.Length - FooterSize;
        file.ReadExactly(footer);
        if (!footer[8..].SequenceEqual(Magic)) return new(file.Length, count, false);
        // Ordinary native member bytes can end with the same marker. A footer
        // must lie wholly beyond the last native payload.
        long nativeEnd = headerLength;
        for (int i = 0; i < count; i++) {
            check();
            var p = catalog.GetPayload(i, file.Length);
            nativeEnd = Math.Max(nativeEnd, p.Offset + p.Stored);
            }
        if (nativeEnd > file.Length - FooterSize) return new(file.Length, count, false);
        long length = BinaryPrimitives.ReadInt64LittleEndian(footer);
        if (length < 8 || length > HeaderLimit || length > file.Length - FooterSize - nativeEnd) throw new InvalidDataException("Invalid RPF9 path index extent.");
        long start = file.Length - FooterSize - length;
        byte[] data = new byte[(int)length];
        file.Position = start;
        file.ReadExactly(data);
        var index = new RpfPathIndex(start, count, true);
        int at = 0;
        if (ReadInt(data, ref at) != count) throw new InvalidDataException("RPF9 path count disagrees with the native index.");
        int dirCount = ReadInt(data, ref at);
        if (dirCount < 0 || count + (long)dirCount > EntryLimit) throw new InvalidDataException("Invalid RPF9 directory count.");
        for (int i = 0; i < count; i++) {
            check();
            int n = ReadInt(data, ref at);
            index.paths[i] = n < 0 ? (null, ~n) : (DecodePath(data, ref at, n), 0);
            }
        for (int i = 0; i < dirCount; i++) {
            check();
            int n = ReadInt(data, ref at);
            index.directories.Add(DecodePath(data, ref at, n));
            }
        if (at != data.Length) throw new InvalidDataException("Unexpected RPF9 path index data.");
        return index;
        }

    internal string Resolve(int slot, ref RpfName name) {
        if (!HasFooter) return name.Display(slot);
        var saved = paths[slot];
        if (saved.Path == null) {
            name = name with { UnresolvedSlot = saved.Slot };
            return name.Display(saved.Slot);
            }
        var computed = RpfName.FromPath(saved.Path);
        if (name.Type != computed.Type || (name.Hash32 != null && name.Hash32 != computed.Hash32) || (name.Hash64 != null && name.Hash64 != computed.Hash64))
            throw new InvalidDataException("Saved RPF9 path disagrees with its native hashes.");
        name = name with { UnresolvedSlot = null };
        return saved.Path;
        }

    private static void WriteInt(Stream stream, int value) {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        stream.Write(bytes);
        }

    private static void WritePath(Stream stream, string path) {
        byte[] bytes = RpfName.Utf8.GetBytes(path);
        WriteInt(stream, bytes.Length);
        stream.Write(bytes);
        }

    internal static void Write(Stream output, IReadOnlyList<Member> files, IReadOnlyList<RpfName> names, IReadOnlyList<Member> dirs, Action check) {
        long length = 8 + 4L * (files.Count + dirs.Count);
        for (int i = 0; i < files.Count; i++) {
            if (names[i].UnresolvedSlot == null) length += RpfName.Utf8.GetByteCount(files[i].Path);
            }
        foreach (Member dir in dirs) length += RpfName.Utf8.GetByteCount(dir.Path);
        if (length > HeaderLimit) throw new NotSupportedException("RPF9 path index exceeds 64 MiB.");
        WriteInt(output, files.Count);
        WriteInt(output, dirs.Count);
        for (int i = 0; i < files.Count; i++) {
            check();
            if (names[i].UnresolvedSlot is int slot) WriteInt(output, ~slot);
            else WritePath(output, files[i].Path);
            }
        foreach (Member dir in dirs) { check(); WritePath(output, dir.Path); }
        Span<byte> footer = stackalloc byte[FooterSize];
        BinaryPrimitives.WriteInt64LittleEndian(footer, length);
        Magic.CopyTo(footer[8..]);
        output.Write(footer);
        }
    }
