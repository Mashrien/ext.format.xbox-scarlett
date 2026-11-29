using static Scarlett.NtfsBinary;

namespace Scarlett;

internal sealed class NtfsVolume {
    private readonly Stream disk;
    private readonly int clusterSize;
    private readonly int recordSize;
    private readonly long volumeBytes;
    private readonly NtfsData mftData;
    private readonly NtfsData mftBitmap;

    internal NtfsVolume(Stream disk) {
        this.disk = disk;
        byte[] boot = new byte[512];
        ReadAt(disk, 0, boot);
        int sector = U16(boot, 11);
        clusterSize = checked(sector * boot[13]);
        if (sector is not (512 or 1024 or 2048 or 4096) || clusterSize < sector ||
            clusterSize > 65536 || (clusterSize & (clusterSize - 1)) != 0) {
            throw new NotSupportedException("NTFS sector or cluster size");
        }
        volumeBytes = checked(I64(boot, 40) * sector);
        if (volumeBytes < sector || volumeBytes > disk.Length) {
            throw Bad("volume length");
        }
        int encoded = (sbyte)boot[64];
        if (encoded == 0 || encoded < -16) {
            throw Bad("file record size");
        }
        recordSize = encoded < 0 ? 1 << -encoded : checked(encoded * clusterSize);
        if (recordSize < 512 || recordSize > 65536 || recordSize % 512 != 0) {
            throw Bad("file record size");
        }
        byte[] record = new byte[recordSize];
        long start = checked(I64(boot, 48) * clusterSize);
        if (start < 0 || start > volumeBytes - recordSize) {
            throw Bad("MFT position");
        }
        ReadAt(disk, start, record);
        Fixup(record);
        List<byte[]> header = Attributes(record);
        if (header.Any(a => U32(a, 0) == 0x20)) {
            throw new NotSupportedException("NTFS MFT with an attribute list");
        }
        mftData = SystemStream(header, 0x80);
        mftBitmap = SystemStream(header, 0xb0);
        long records = mftData.Length / recordSize;
        if (records < 16 || mftData.Length % recordSize != 0 || mftBitmap.Length < Units(records, 8)) {
            throw Bad("MFT size");
        }
    }

    private NtfsData SystemStream(List<byte[]> header, uint type) =>
        new(disk, header.Where(a => U32(a, 0) == type && a[9] == 0), clusterSize, volumeBytes);

    private readonly record struct Name(long Parent, string Text);
    private readonly record struct DataLocation(long Reference, int Instance);
    private sealed class Inode(long reference) {
        internal readonly long Reference = reference;
        internal bool FoundBase;
        internal bool HasExtensions;
        internal bool HasAttributeList;
        internal bool Directory;
        internal readonly List<Name> Names = [];
        internal readonly List<DataLocation> Data = [];
        internal uint Flags;
        internal long Length = -1;
    }

    internal void List(string prefix, List<Member> result, Action check) {
        Dictionary<long, Inode> files = ScanMft(check);
        Inode root = files.Values.SingleOrDefault(n => (n.Reference & RecordMask) == 5) ?? throw Bad("root directory");
        if (!root.Directory || !root.FoundBase) {
            throw Bad("root directory flags");
        }
        Dictionary<long, List<(Inode File, string Name)>> children = [];
        foreach (Inode entry in files.Values) {
            if (!entry.FoundBase) {
                throw Bad("missing base file record");
            }
            if (entry.HasExtensions && !entry.HasAttributeList) {
                throw Bad("extension record without an attribute list");
            }
            if (entry == root) {
                continue;
            }
            foreach (Name name in entry.Names) {
                long parentId = name.Parent & RecordMask;
                if (parentId >= 16 || parentId == 5) {
                    if (!files.TryGetValue(name.Parent, out Inode? parent) || !parent.Directory) {
                        throw Bad("filename parent reference");
                    }
                }
                if (!children.TryGetValue(name.Parent, out var siblings)) {
                    children.Add(name.Parent, siblings = []);
                }
                siblings.Add((entry, name.Text));
            }
        }

        // Records below 16 are system files. Their descendants (for example
        // $Extend/$ObjId) are omitted from the public file tree.
        HashSet<long> knownDirectory = [root.Reference];
        Queue<long> systemParents = new(children.Keys.Where(r => (r & RecordMask) < 16 && (r & RecordMask) != 5));
        while (systemParents.TryDequeue(out long parentRef)) {
            if (!knownDirectory.Add(parentRef) || !children.TryGetValue(parentRef, out var systemChildren)) continue;
            foreach ((Inode file, _) in systemChildren) {
                if (file.Directory) systemParents.Enqueue(file.Reference);
            }
        }

        Queue<(Inode Directory, string Prefix, int Depth)> queue = new();
        queue.Enqueue((root, prefix, prefix.Length == 0 ? 0 : 1));
        long pathCharacters = result.Sum(m => (long)m.Path.Length);
        while (queue.TryDequeue(out var item)) {
            if (!children.TryGetValue(item.Directory.Reference, out var list)) {
                continue;
            }
            if (item.Depth >= PluginProtocol.MaxPathDepth) {
                throw Bad("directory depth exceeds the host limit");
            }
            foreach ((Inode node, string name) in list) {
                check();
                int length = checked(item.Prefix.Length + name.Length);
                pathCharacters += length;
                if (length > PluginProtocol.MaxPathCharacters || result.Count >= PluginProtocol.MaxEntries ||
                    pathCharacters > PluginProtocol.MaxMessageBytes) {
                    throw Bad("catalogue exceeds host limits");
                }
                string path = item.Prefix + name;
                if (node.Directory) {
                    if (!knownDirectory.Add(node.Reference)) {
                        throw Bad("directory cycle or duplicate link");
                    }
                    result.Add(new(path, 0, () => Stream.Null, true));
                    queue.Enqueue((node, path + "/", item.Depth + 1));
                } else {
                    bool special = (node.Flags & (0x4000 | 0x0800 | 0x0400)) != 0;
                    if (node.Length < 0 && !special) {
                        throw Bad("missing unnamed DATA");
                    }
                    result.Add(new(path, Math.Max(0, node.Length), () => special
                        ? throw new NotSupportedException("NTFS compressed, encrypted or reparse-point file")
                        : OpenData(node, check)));
                }
            }
        }
        if (children.Keys.Any(parent => !knownDirectory.Contains(parent))) {
            throw Bad("directory cycle outside the root");
        }
    }

    private Dictionary<long, Inode> ScanMft(Action check) {
        Dictionary<long, Inode> files = [];
        using Stream mft = mftData.Open();
        using Stream bitmap = mftBitmap.Open();
        long records = mftData.Length / recordSize;
        byte[] bits = new byte[4096], record = new byte[recordSize];
        long retainedBytes = 0;
        for (long first = 0; first < records; first += bits.Length * 8L) {
            int count = (int)Math.Min(bits.Length * 8L, records - first);
            bitmap.ReadExactly(bits.AsSpan(0, (count + 7) / 8));
            for (int bit = 0; bit < count; bit++) {
                if ((bit & 255) == 0) check();
                if ((bits[bit / 8] & (1 << (bit % 8))) == 0) {
                    continue;
                }
                long number = first + bit;
                if (number < 16 && number != 5) {
                    continue;
                }
                ReadFileRecord(mft, number, record);
                int flags = U16(record, 22);
                if ((flags & 1) == 0) {
                    throw Bad("allocated MFT record flags");
                }
                long reference = ((long)U16(record, 16) << 48) | number;
                long owner = I64(record, 32);
                long ownerId = owner & RecordMask;
                if (owner != 0 && ownerId < 16 && ownerId != 5) {
                    continue;
                }
                long key = owner == 0 ? reference : owner;
                if (!files.TryGetValue(key, out Inode? node)) {
                    if (files.Count >= PluginProtocol.MaxEntries + 16) {
                        throw Bad("file count exceeds host limit");
                    }
                    files.Add(key, node = new(key));
                }
                if (owner == 0) {
                    node.FoundBase = true;
                    node.Directory = (flags & 2) != 0;
                } else {
                    node.HasExtensions = true;
                }
                CaptureAttributes(node, reference, Attributes(record), ref retainedBytes);
            }
        }
        return files;
    }

    private void ReadFileRecord(Stream mft, long number, byte[] record) {
        mft.Position = checked(number * recordSize);
        mft.ReadExactly(record);
        Fixup(record);
        if (!record.AsSpan(0, 4).SequenceEqual("FILE"u8)) {
            throw Bad("MFT file signature");
        }
    }

    private static void CaptureAttributes(Inode node, long reference, List<byte[]> attributes, ref long retainedBytes) {
        foreach (byte[] attr in attributes) {
            uint type = U32(attr, 0);
            if (type == 0x20) node.HasAttributeList = true;
            if (type == 0x10) node.Flags = U32(ResidentValue(attr), 32);
            if (type == 0x80 && attr[9] == 0) {
                // Store the record and instance, including for resident data.
                // Listing memory then stays independent of inline file contents.
                node.Data.Add(new(reference, U16(attr, 14)));
                retainedBytes += 16;
                if (attr[8] == 0 || I64(attr, 16) == 0) {
                    if (node.Length >= 0) {
                        throw Bad("duplicate unnamed DATA");
                    }
                    node.Length = attr[8] == 0 ? ResidentValue(attr).Length : I64(attr, 48);
                    if (node.Length < 0) {
                        throw Bad("negative DATA length");
                    }
                }
            } else if (type == 0x30) {
                Span<byte> name = ResidentValue(attr);
                if (name.Length < 66 || name[65] > 3 || name.Length < 66 + name[64] * 2) {
                    throw Bad("filename");
                }
                if (name[65] == 2) continue; // DOS alias paired with a Win32 name.
                string value = Utf16.GetString(name.Slice(66, name[64] * 2));
                if ((node.Reference & RecordMask) == 5 && value == ".") {
                    continue;
                }
                if (value.Length == 0 || value is "." or ".." || value.IndexOfAny(['/', '\\', '\0', ':']) >= 0)
                    throw new NotSupportedException("Unrepresentable NTFS filename");
                node.Names.Add(new(I64(name, 0), value));
                retainedBytes += 16 + value.Length * 2;
            }
            if (retainedBytes > PluginProtocol.MaxMessageBytes) {
                throw Bad("catalogue metadata exceeds host limit");
            }
        }
    }

    private Stream OpenData(Inode node, Action check) {
        using Stream mft = mftData.Open();
        byte[] record = new byte[recordSize];
        List<byte[]> attributes = [];
        long bytes = 0;
        foreach (DataLocation location in node.Data) {
            check();
            ReadFileRecord(mft, location.Reference & RecordMask, record);
            if (U16(record, 16) != (ushort)(location.Reference >> 48)) {
                throw Bad("stale DATA reference");
            }
            byte[] attribute = Attributes(record).Single(a => U32(a, 0) == 0x80 && a[9] == 0 && U16(a, 14) == location.Instance);
            bytes += attribute.Length;
            if (bytes > PluginProtocol.MaxMessageBytes) {
                throw Bad("DATA mapping pairs exceed host limit");
            }
            attributes.Add(attribute);
        }
        NtfsData data = new(disk, attributes, clusterSize, volumeBytes);
        if (data.Length != node.Length) {
            throw Bad("DATA length changed");
        }
        return data.Open();
    }
}
