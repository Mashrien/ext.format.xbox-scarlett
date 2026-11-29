// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Scarlett;

internal static class XvdFormat {
    private const uint AuthoredFlags = 2 | 4 | 8; // No encryption, no integrity tree, 512-byte sectors.
    private static readonly Guid WriterUserId = new("bc143b1a-3d69-40b8-adbb-9ba28a01ca0d");

    internal static bool IsXvc(FileStream file) {
        Span<byte> type = stackalloc byte[4];
        XvdLayout.ReadAt(file, 0x284, type);
        return XvdLayout.IsXvcContent(XvdLayout.U32(type, 0));
        }

    internal static ArchiveView Open(FileStream file, Action check) {
        XvdLayout layout = new XvdLayout(file);
        XvcDescriptor? descriptor = ReadDescriptor(file, layout, check);
        XvdDisk disk = new XvdDisk(file, layout, descriptor, check);
        ArchiveView volume = NtfsFormat.Open(disk, check);
        bool canRewrite = volume.CanRewrite && IsAuthored(file, layout, descriptor);
        return new ArchiveView(volume.Members, canRewrite);
        }

    private static XvcDescriptor? ReadDescriptor(FileStream file, XvdLayout layout, Action check) =>
        layout.IsXvc && layout.DescriptorLength != 0 ? new XvcDescriptor(file, layout, check) : null;

    internal static void Write(Stream output, IReadOnlyList<Member> members, bool xvc, Action check,
        FileStream? original = null) {
        if (!output.CanWrite || !output.CanSeek) {
            throw new NotSupportedException("Writing a fixed XVD requires a seekable output.");
            }
        long created;
        Guid id;
        uint version;
        if (original != null) {
            XvdLayout old = new XvdLayout(original);
            XvcDescriptor? descriptor = ReadDescriptor(original, old, check);
            if (old.IsXvc != xvc || !IsAuthored(original, old, descriptor)) {
                throw new NotSupportedException("Existing XVD metadata cannot be preserved by this writer.");
                }
            id = new Guid(old.Header.AsSpan(0x220, 16));
            created = XvdLayout.Offset(old.Header, 0x210);
            version = descriptor?.Version ?? 0;
            }
        else {
            created = DateTime.UtcNow.ToFileTimeUtc();
            id = Guid.NewGuid();
            version = xvc ? NewDescriptorVersion() : 0;
            }
        check();
        long diskStart = XvdLayout.HeaderSize + (xvc ? XvdLayout.PageSize : 0);
        // The caller supplies a fresh staging stream. The NTFS writer uses
        // positions and SetLength relative to the beginning of the filesystem.
        output.SetLength(0);
        output.SetLength(diskStart);
        using DiskOutput disk = new DiskOutput(output, diskStart);
        NtfsFormat.Write(disk, members, check);
        check();
        byte[]? xvcData = xvc ? MakeDescriptor(disk.Length, created, id, version) : null;
        output.Position = 0;
        output.Write(MakeHeader(disk.Length, created, id, xvcData));
        if (xvcData != null) {
            output.Write(xvcData);
            }
        output.Position = output.Length;
        }

    private static uint NewDescriptorVersion() => Environment.GetEnvironmentVariable("SCARLETT_XVC_VERSION") switch {
        null or "2" => 2,
        "1" => 1,
        _ => throw new ArgumentException("SCARLETT_XVC_VERSION must be 1 or 2.")
        };

    private static bool IsAuthored(FileStream file, XvdLayout layout, XvcDescriptor? descriptor) {
        long expectedDiskStart = XvdLayout.HeaderSize + (layout.IsXvc ? XvdLayout.PageSize : 0);
        Guid owner = new Guid(layout.Header.AsSpan(0x230, 16));
        if (layout.Flags != AuthoredFlags || layout.IsDynamic || owner != WriterUserId ||
            layout.DiskOffset != expectedDiskStart || file.Length - layout.DiskOffset != layout.DriveLength) {
            return false;
            }
        long created = BinaryPrimitives.ReadInt64LittleEndian(layout.Header.AsSpan(0x210));
        Guid id = new Guid(layout.Header.AsSpan(0x220, 16));
        byte[]? xvcData = null;
        if (layout.IsXvc) {
            if (layout.DescriptorLength != XvdLayout.PageSize || descriptor == null) {
                return false;
                }
            xvcData = MakeDescriptor(layout.DriveLength, created, id, descriptor.Version);
            byte[] existingDescriptor = XvdLayout.ReadBytes(file, layout.DescriptorOffset, XvdLayout.PageSize);
            if (!existingDescriptor.AsSpan().SequenceEqual(xvcData)) {
                return false;
                }
            }
        return layout.Header.AsSpan().SequenceEqual(MakeHeader(layout.DriveLength, created, id, xvcData));
        }

    private static byte[] MakeHeader(long length, long created, Guid id, byte[]? xvcData) {
        byte[] bytes = new byte[XvdLayout.HeaderSize];
        "msft-xvd"u8.CopyTo(bytes.AsSpan(0x200));
        Put32(bytes, 0x208, AuthoredFlags);
        Put32(bytes, 0x20c, 3);
        Put64(bytes, 0x210, created);
        Put64(bytes, 0x218, length);
        id.TryWriteBytes(bytes.AsSpan(0x220, 16));
        WriterUserId.TryWriteBytes(bytes.AsSpan(0x230, 16));
        Put32(bytes, 0x298, XvdLayout.BlockSize);
        if (xvcData != null) {
            Put32(bytes, 0x284, 1); // Title content, fixed virtual disk.
            Put32(bytes, 0x290, (uint)xvcData.Length);
            SHA256.HashData(xvcData, bytes.AsSpan(0x260, 32));
            }
        return bytes;
        }

    private static byte[] MakeDescriptor(long diskLength, long created, Guid id, uint version) {
        byte[] bytes = new byte[XvdLayout.PageSize];
        id.TryWriteBytes(bytes.AsSpan(0, 16));
        Encoding.Unicode.GetBytes("NTFS", bytes.AsSpan(0xc10));
        Put32(bytes, 0xd10, version);
        Put32(bytes, 0xd14, 3);
        Put32(bytes, 0xd24, 1); // The complete filesystem is the initial play region.
        Put64(bytes, 0xd28, checked(XvdLayout.HeaderSize + XvdLayout.PageSize + diskLength));
        Put64(bytes, 0xd30, created);
        WriteRegion(bytes, 0, 0x40000005, "XVC-HD", 0, XvdLayout.HeaderSize);
        WriteRegion(bytes, 1, 0x40000001, "XVC-MD", XvdLayout.HeaderSize, XvdLayout.PageSize);
        WriteRegion(bytes, 2, 1, "NTFS", XvdLayout.HeaderSize + XvdLayout.PageSize, diskLength);
        return bytes;
        }

    private static void WriteRegion(byte[] descriptor, int index, uint id, string name, long start, long length) {
        int offset = 0xda8 + index * 0x80;
        Put32(descriptor, offset, id);
        BinaryPrimitives.WriteUInt16LittleEndian(descriptor.AsSpan(offset + 4), ushort.MaxValue);
        Put32(descriptor, offset + 8, 0x53); // Resident, initial play, present, available.
        Encoding.Unicode.GetBytes(name, descriptor.AsSpan(offset + 0x10, 0x40));
        Put64(descriptor, offset + 0x50, start);
        Put64(descriptor, offset + 0x58, length);
        }

    private static void Put32(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
    private static void Put64(byte[] bytes, int offset, long value) =>
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(offset), value);

    private sealed class DiskOutput(Stream output, long start) : Stream {
        private long position;
        public override long Length => output.Length - start;
        public override long Position {
            get => position;
            set => position = value >= 0 ? value : throw new IOException("Negative disk position.");
            }
        public override bool CanWrite => true;
        public override bool CanRead => false;
        public override bool CanSeek => true;
        public override long Seek(long offset, SeekOrigin origin) {
            Position = origin switch {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => checked(position + offset),
                SeekOrigin.End => checked(Length + offset),
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
                };
            return Position;
            }
        public override void SetLength(long value) {
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            output.SetLength(checked(start + value));
            position = Math.Min(position, value);
            }
        public override void Write(ReadOnlySpan<byte> buffered) {
            output.Position = checked(start + position);
            output.Write(buffered);
            position += buffered.Length;
            }
        public override void Write(byte[] b, int offset, int count) => Write(b.AsSpan(offset, count));
        public override void Flush() => output.Flush();
        public override int Read(byte[] b, int offset, int count) => throw new NotSupportedException();
        }
    }
