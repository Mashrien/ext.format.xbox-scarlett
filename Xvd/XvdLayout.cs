// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;

namespace Scarlett;

internal sealed class XvdLayout {
    internal const int PageSize = 4096;
    internal const int HeaderSize = 3 * PageSize;
    internal const int BlockSize = 170 * PageSize;
    internal readonly byte[] Header;
    internal readonly bool IsXvc;
    internal readonly bool IsDynamic;
    internal readonly bool Encrypted;
    internal readonly bool HasIntegrity;
    internal readonly long DriveLength;
    internal readonly long MutableOffset;
    internal readonly long HashOffset;
    internal readonly long UserOffset;
    internal readonly long DescriptorOffset;
    internal readonly long BatOffset;
    internal readonly long DiskOffset;
    internal readonly uint DescriptorLength;
    internal readonly uint BatLength;
    internal readonly uint Flags;
    internal readonly byte MutablePages;
    private readonly long upperHashPages;
    private readonly long hashedPages;

    internal XvdLayout(FileStream file) {
        Header = ReadBytes(file, 0, HeaderSize);
        if (!Header.AsSpan(0x200, 8).SequenceEqual("msft-xvd"u8)) {
            throw new InvalidDataException("Missing XVD header signature.");
            }
        if (U32(Header, 0x20c) != 3 || U32(Header, 0x298) != BlockSize) {
            throw new NotSupportedException("Only XVD version 3 with 0xAA000-byte blocks is supported.");
            }
        uint diskType = U32(Header, 0x280);
        if (diskType > 1) {
            throw new NotSupportedException($"Unsupported XVD disk type {diskType}.");
            }
        IsDynamic = diskType == 1;
        IsXvc = IsXvcContent(U32(Header, 0x284));
        Flags = U32(Header, 0x208);
        if ((Flags & 0x10) != 0 || (Flags & ~0xffu) != 0) {
            throw new NotSupportedException("Unsupported XVD volume flags or resilient data copies.");
            }
        Encrypted = (Flags & 2) == 0;
        HasIntegrity = (Flags & 4) == 0;
        DriveLength = Offset(Header, 0x218);
        MutablePages = Header[0x470];
        DescriptorLength = U32(Header, 0x290);
        BatLength = U32(Header, 0x294);
        if (!IsXvc && DescriptorLength != 0) {
            throw new InvalidDataException("XVC descriptor on a non-XVC content type.");
            }
        if (IsXvc && DescriptorLength == 0 && Encrypted) {
            throw new InvalidDataException("Encrypted XVC lacks its region descriptor.");
            }

        long userBytes = Align(U32(Header, 0x28c));
        long descriptorBytes = Align(DescriptorLength);
        long batBytes = Align(BatLength);
        MutableOffset = HeaderSize + Align(U32(Header, 0x288));
        HashOffset = MutableOffset + MutablePages * PageSize;
        hashedPages = DivideUp(DriveLength, PageSize) + (userBytes + descriptorBytes + batBytes) / PageSize;
        long hashPages = 0;
        if (HasIntegrity && hashedPages != 0) {
            long level = DivideUp(hashedPages, 170);
            hashPages = level;
            for (int depth = 1; level > 1; depth++) {
                if (depth >= 4) {
                    throw new NotSupportedException("XVD requires more than four hash-tree levels.");
                    }
                level = DivideUp(level, 170);
                upperHashPages += level;
                }
            hashPages += upperHashPages;
            }
        UserOffset = checked(HashOffset + hashPages * PageSize);
        DescriptorOffset = checked(UserOffset + userBytes);
        BatOffset = checked(DescriptorOffset + descriptorBytes);
        DiskOffset = checked(BatOffset + batBytes);
        CheckRange(file.Length, 0, DiskOffset);
        }

    internal static bool IsXvcContent(uint type) => type is 1 or 6 or 15 or 16 or 24 or 25 or 26;
    internal static long DivideUp(long value, int size) => value / size + (value % size == 0 ? 0 : 1);
    private static long Align(uint value) => DivideUp(value, PageSize) * PageSize;
    internal static ushort U16(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt16LittleEndian(b[at..]);
    internal static uint U32(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt32LittleEndian(b[at..]);
    internal static long Offset(ReadOnlySpan<byte> b, int at) {
        long result = BinaryPrimitives.ReadInt64LittleEndian(b[at..]);
        if (result < 0) {
            throw new InvalidDataException("XVD offset exceeds the supported seek range.");
            }
        return result;
        }

    internal static void CheckRange(long limit, long offset, long length) {
        if (offset < 0 || length < 0 || offset > limit || length > limit - offset) {
            throw new InvalidDataException("XVD extent exceeds its backing data.");
            }
        }

    internal static void ReadAt(FileStream file, long offset, Span<byte> target) {
        while (!target.IsEmpty) {
            int n = RandomAccess.Read(file.SafeFileHandle, target, offset);
            if (n == 0) {
                throw new EndOfStreamException("Truncated XVD data.");
                }
            target = target[n..];
            offset = checked(offset + n);
            }
        }

    internal static byte[] ReadBytes(FileStream file, long offset, int count) {
        byte[] bytes = new byte[count];
        ReadAt(file, offset, bytes);
        return bytes;
        }

    internal uint ReadDataUnit(FileStream file, long pageOffset, long regionStart) {
        if (!HasIntegrity) {
            return checked((uint)((pageOffset - regionStart) / PageSize));
            }
        long index = (pageOffset - UserOffset) / PageSize;
        if (pageOffset < UserOffset || index >= hashedPages) {
            throw new InvalidDataException("Invalid XVD hash entry.");
            }
        long leaf = HashOffset + (upperHashPages + index / 170) * PageSize + index % 170 * 24;
        Span<byte> entry = stackalloc byte[4];
        ReadAt(file, leaf + 20, entry);
        return U32(entry, 0);
        }
    }

internal sealed record XvcRegion(uint Id, long Start, long End, bool Present, string? KeyVariable);

internal sealed class XvcDescriptor {
    internal readonly XvcRegion[] Regions;
    internal readonly uint Version;

    internal XvcDescriptor(FileStream file, XvdLayout layout, Action check) {
        if (layout.DescriptorLength < 0xda8) {
            throw new InvalidDataException("Truncated XVC descriptor.");
            }
        byte[] info = XvdLayout.ReadBytes(file, layout.DescriptorOffset, 0xda8);
        Version = XvdLayout.U32(info, 0xd10);
        if (Version is not (1 or 2)) {
            throw new NotSupportedException($"Unsupported XVC descriptor version {Version}.");
            }
        uint count = XvdLayout.U32(info, 0xd14);
        ushort keyCount = XvdLayout.U16(info, 0xd1e);
        if (count > 65536 || keyCount > 192) {
            throw new InvalidDataException("XVC region or key count exceeds capacity.");
            }
        long tableEnd = 0xda8 + count * 0x80L + XvdLayout.U32(info, 0xd3c) * 12L;
        if (Version == 2) {
            tableEnd += XvdLayout.U32(info, 0xd50) * 0x188L;
            }
        if (tableEnd > layout.DescriptorLength) {
            throw new InvalidDataException("XVC tables exceed the descriptor length.");
            }
        byte[]? presence = null;
        if (Version == 2 && layout.MutablePages > 0) {
            if (count > layout.MutablePages * XvdLayout.PageSize) {
                throw new InvalidDataException("XVC presence table exceeds mutable metadata.");
                }
            presence = XvdLayout.ReadBytes(file, layout.MutableOffset, (int)count);
            }
        byte[] table = XvdLayout.ReadBytes(file, layout.DescriptorOffset + 0xda8, (int)count * 0x80);
        List<XvcRegion> ranges = new List<XvcRegion>((int)count);
        HashSet<uint> ids = new HashSet<uint>();
        for (int i = 0; i < count; i++) {
            if ((i & 255) == 0) {
                check();
                }
            ReadOnlySpan<byte> entry = table.AsSpan(i * 0x80, 0x80);
            uint id = XvdLayout.U32(entry, 0);
            if (!ids.Add(id)) {
                throw new InvalidDataException("Duplicate XVC region ID.");
                }
            long start = XvdLayout.Offset(entry, 0x50);
            long length = XvdLayout.Offset(entry, 0x58);
            long end = checked(start + length);
            ushort key = XvdLayout.U16(entry, 4);
            string? variable = RegionKeyVariable(info, layout, key, keyCount, start, end);
            if (length > 0) {
                bool present = presence == null || (presence[i] & 1) != 0;
                ranges.Add(new XvcRegion(id, start, end, present, variable));
                }
            }
        ranges.Sort((a, b) => a.Start.CompareTo(b.Start));
        for (int i = 1; i < ranges.Count; i++) {
            if (ranges[i].Start < ranges[i - 1].End) {
                throw new InvalidDataException("Overlapping XVC regions.");
                }
            }
        Regions = ranges.ToArray();
        }

    private static string? RegionKeyVariable(byte[] descriptor, XvdLayout layout, ushort key, ushort keyCount,
        long start, long end) {
        if (key == ushort.MaxValue) {
            return null;
            }
        if (key >= keyCount) {
            throw new InvalidDataException("Invalid XVC region key index.");
            }
        if (end > start) {
            if (start % XvdLayout.PageSize != 0 || end % XvdLayout.PageSize != 0) {
                throw new NotSupportedException("Encrypted XVC regions must be page aligned.");
                }
            bool overlapsDescriptor = start < layout.BatOffset && end > layout.DescriptorOffset;
            if (start < layout.UserOffset || overlapsDescriptor) {
                throw new InvalidDataException("Encrypted XVC region overlaps container metadata.");
                }
            }
        if (!layout.Encrypted) {
            return null;
            }
        if ((layout.Flags & 0x40) == 0) {
            throw new NotSupportedException("Unsupported XVC XTS tweak variant.");
            }
        ReadOnlySpan<byte> keyId = descriptor.AsSpan(0x10 + 16 * key, 16);
        return "SCARLETT_XVC_CIK_" + Convert.ToHexString(keyId);
        }
    }
