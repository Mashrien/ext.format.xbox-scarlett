// SPDX-License-Identifier: GPL-3.0-only
// Based on the RPF9 layout documented by game-archive-stream and Two-Play/openRAGE.
using System.Buffers.Binary;

namespace Scarlett;

internal sealed class RpfCatalog {
    internal const ulong Resource = 0xba180afb232d1b4b, Chunked = 0x33f70dfaf2c50989, Raw = 0x4eaa16dd829995bc;
    internal const ulong Hash32 = 0xb7076b6245d35fb5, Hash64 = 0x73bcb72dce74f11f, Chunks = 0xe0c12d7a5d4884c5, Encryption = 0x286030a358a789fb;
    internal const int HeaderLimit = 64 << 20, EntryLimit = 1_000_000;
    internal readonly record struct Payload(ulong Kind, long Offset, long Stored, long Length, byte Type, byte Layout);
    private sealed record Table(int Count, int Start, int Stride, int Column, int Matrix, int Columns);
    private readonly Dictionary<ulong,Table> tables = new();
    private readonly byte[] header;
    private readonly int width;
    internal int Count { get; }
    internal bool PlainTables { get; }

    internal static int U16(ReadOnlySpan<byte> bytes, int at) => BinaryPrimitives.ReadUInt16LittleEndian(bytes[at..]);
    internal static uint U32(ReadOnlySpan<byte> bytes, int at) => BinaryPrimitives.ReadUInt32LittleEndian(bytes[at..]);
    internal static ulong U64(ReadOnlySpan<byte> bytes, int at) => BinaryPrimitives.ReadUInt64LittleEndian(bytes[at..]);
    internal static int Align(int value, int alignment) => checked(value + alignment - 1) & -alignment;
    internal static long Align16(long value) => checked(value + 15) & ~15L;

    internal RpfCatalog(byte[] header) {
        this.header = header;
        int split = checked((int)U32(header, 8));
        int directories = U16(header, 0x1a), blobSize = checked((int)U32(header, 0x1c));
        int total = U16(header, 0x20), secondary = U16(header, 0x22), primary = total - secondary;
        Count = checked((int)U32(header, 0x24));
        width = header[0x2c];
        if (primary < 0 || width is not (1 or 2 or 4) || Count > EntryLimit || (Count != 0 && total == 0))
            throw new InvalidDataException("Invalid RPF9 table dimensions.");
        int alignment = (header[0x2d] & 1) != 0 ? 16 : 8;
        int descriptors = Align(checked(Align(64 + directories * 8, alignment) + blobSize), alignment);
        int indices = Align(checked(descriptors + total * 24), width);
        int data = Align(checked(indices + primary * Count * width), 8);
        int secondaryIndices = Align(split, width);
        int secondaryData = Align(checked(secondaryIndices + secondary * Count * width), 8);
        if (data > split || secondaryData > header.Length) throw new InvalidDataException("RPF9 tables exceed their header.");
        PlainTables = directories == 0 && blobSize == 0 && header[0x2d] <= 1 &&
            !header.AsSpan(12, 14).ContainsAnyExcept((byte)0) && !header.AsSpan(40, 4).ContainsAnyExcept((byte)0) &&
            !header.AsSpan(46, 18).ContainsAnyExcept((byte)0);
        for (int i = 0; i < total; i++) {
            int at = descriptors + i * 24;
            bool first = i < primary;
            ulong kind = U64(header, at);
            int count = checked((int)U32(header, at + 8));
            int start = checked((int)U32(header, at + 12) + (first ? data : secondaryData));
            int stride = U16(header, at + 16);
            if ((count > 0 && stride == 0) || start + (long)count * stride > (first ? split : header.Length)) throw new InvalidDataException("Invalid RPF9 record extent.");
            var table = new Table(count, start, stride, first ? i : i - primary, first ? indices : secondaryIndices, first ? primary : secondary);
            if (!tables.TryAdd(kind, table)) throw new InvalidDataException("Duplicate RPF9 table type.");
            PlainTables &= !header.AsSpan(at + 18, 6).ContainsAnyExcept((byte)0) &&
                (kind switch { Raw => stride == 16, Hash32 => stride == 4, Hash64 => stride == 8, _ => false });
            }
        if (PlainTables) {
            var areas = new List<(int Start, int Size)> {
                (0, 64), (descriptors, total * 24), (indices, primary * Count * width),
                (secondaryIndices, secondary * Count * width)
                };
            foreach (Table table in tables.Values) {
                areas.Add((table.Start, table.Count * table.Stride));
                var referenced = new System.Collections.BitArray(table.Count);
                for (int i = 0; i < Count; i++) {
                    int pos = RecordOffset(table, i);
                    if (pos >= 0) referenced[(pos - table.Start) / table.Stride] = true;
                    }
                for (int i = 0; i < table.Count; i++) {
                    if (!referenced[i] && header.AsSpan(table.Start + i * table.Stride, table.Stride).ContainsAnyExcept((byte)0)) {
                        PlainTables = false;
                        break;
                        }
                    }
                }
            // A foreign header can carry signatures or unrecognized data in its
            // unused space. Only rebuild when all gaps consist of ordinary padding.
            areas.Sort();
            int end = 0;
            foreach (var area in areas) {
                if (area.Size == 0) continue;
                if (area.Start < end || header.AsSpan(end, area.Start - end).ContainsAnyExcept((byte)0)) {
                    PlainTables = false;
                    break;
                    }
                end = area.Start + area.Size;
                }
            if (header.AsSpan(end).ContainsAnyExcept((byte)0)) PlainTables = false;
            }
        }

    private int RecordOffset(Table table, int slot) {
        int cell = table.Matrix + (slot * table.Columns + table.Column) * width;
        uint index, none;
        if (width == 1) { index = header[cell]; none = byte.MaxValue; }
        else if (width == 2) { index = (uint)U16(header, cell); none = ushort.MaxValue; }
        else { index = U32(header, cell); none = uint.MaxValue; }
        if (index == none) return -1;
        if (index >= table.Count) throw new InvalidDataException("Invalid RPF9 record index.");
        return table.Start + (int)index * table.Stride;
        }

    internal ReadOnlySpan<byte> Record(ulong kind, int slot, int minimum) {
        if (!tables.TryGetValue(kind, out Table? table)) return default;
        int offset = RecordOffset(table, slot);
        if (offset < 0) return default;
        if (table.Stride < minimum) throw new InvalidDataException("Truncated RPF9 record.");
        return header.AsSpan(offset, table.Stride);
        }

    internal RpfName Name(int slot, byte type) {
        var hash32 = Record(Hash32, slot, 4);
        var hash64 = Record(Hash64, slot, 8);
        return new(type, hash32.IsEmpty ? null : U32(hash32, 0), hash64.IsEmpty ? null : U64(hash64, 0), slot);
        }

    internal Payload GetPayload(int slot, long archiveLength) {
        foreach (Table t in tables.Values) RecordOffset(t, slot);
        var raw = Record(Raw, slot, 16);
        var chunked = Record(Chunked, slot, 24);
        var resource = Record(Resource, slot, 18);
        if ((raw.IsEmpty ? 0 : 1) + (chunked.IsEmpty ? 0 : 1) + (resource.IsEmpty ? 0 : 1) != 1)
            throw new InvalidDataException("RPF9 slot has conflicting or missing payload records.");
        Payload p;
        if (!raw.IsEmpty) {
            p = new(Raw, (long)U32(raw, 4) << 4, (long)U32(raw, 0) << 4, (long)(U64(raw, 8) & 0xffffffffffff), raw[14], raw[15]);
            }
        else if (!chunked.IsEmpty) {
            p = new(Chunked, (long)(U64(chunked, 0) & 0xffffffffff) << 4, (long)(U64(chunked, 8) & 0xffffffffff) << 4,
                (long)(U64(chunked, 16) & 0xfffffffffff), chunked[5], chunked[6]);
            }
        else {
            p = new(Resource, (long)U32(resource, 12) << 4, (long)U32(resource, 8) << 4,
                (long)(U32(resource, 0) & 0x7ffffff0) + (U32(resource, 4) & 0xfffffff0), resource[16], resource[17]);
            }
        if (p.Offset + p.Stored > archiveLength || (p.Stored != 0 && p.Offset < header.Length) || (p.Stored == 0 && p.Length != 0))
            throw new InvalidDataException("RPF9 payload lies outside the archive.");
        return p;
        }

    internal RpfSegment[] Segments(int slot, Payload p, long stored) {
        var descriptor = Record(Chunks, slot, 8);
        if (descriptor.IsEmpty) {
            if (p.Kind == Resource || p.Layout > 1) throw new NotSupportedException($"Unsupported RPF9 storage layout {p.Layout}.");
            if (p.Layout == 0 && p.Length > stored) throw new InvalidDataException("Truncated RPF9 member.");
            return [new(0, p.Layout == 0 ? p.Length : stored, p.Length, p.Layout == 0 ? RpfCodec.Stored : RpfCodec.Deflate)];
            }
        if (descriptor.Length != 8 || descriptor[6] != 8) throw new NotSupportedException("Unsupported RPF9 chunk descriptor.");
        int list = checked(RecordOffset(tables[Chunks], slot) + (int)U32(descriptor, 0));
        int count = U16(descriptor, 4);
        if (list > header.Length - count * 8) throw new InvalidDataException("RPF9 chunk list exceeds the header.");
        var segments = new RpfSegment[count];
        long next = 0, decoded = 0;
        for (int i = 0; i < count; i++) {
            ulong value = U64(header, list + i * 8);
            uint low = (uint)value, high = (uint)(value >> 32);
            long offset = next, size, packed;
            uint codec;
            switch (descriptor[7]) {
                case 2:
                    size = (long)low << 4;
                    packed = ((long)(high & 0x03ffffff) << 4) - ((high >> 26) & 15);
                    codec = high >> 30;
                    break;
                case 3:
                    offset = (long)(high & 0x0fffffff) << 4;
                    size = 65536 - (low & 0xffff);
                    packed = 65536 - (low >> 16);
                    codec = high >> 28;
                    break;
                case 4:
                    size = (long)(value & 0xffffff);
                    packed = (long)((value >> 24) & 0xffffff) - ((high >> 20) & 15);
                    codec = high >> 24;
                    break;
                default: throw new NotSupportedException("Unsupported RPF9 chunk encoding.");
                }
            if (codec is not (0 or 3)) throw new NotSupportedException($"Unsupported RPF9 chunk codec {codec}.");
            if (packed < 0 || offset + packed > stored || (codec == 0 && size != packed)) throw new InvalidDataException("Invalid RPF9 chunk length.");
            segments[i] = new(offset, packed, size, codec == 0 ? RpfCodec.Stored : RpfCodec.Zlib);
            next = Align16(offset + packed);
            decoded = checked(decoded + size);
            }
        if (decoded != p.Length) throw new InvalidDataException("RPF9 chunks disagree with the member length.");
        return segments;
        }
    }
