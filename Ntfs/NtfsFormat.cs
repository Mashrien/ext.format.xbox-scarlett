using System.Security.Cryptography;
using static Scarlett.NtfsBinary;

namespace Scarlett;

internal static class NtfsFormat {
    internal static void Write(Stream output, IReadOnlyList<Member> members, Action check) => new NtfsWriter(members, check).Write(output);
    internal static ArchiveView Open(Stream disk, Action check) {
        List<NtfsPartitions.Partition> partitions = NtfsPartitions.Find(disk);
        if (partitions.Count == 0) {
            throw new NotSupportedException("Disk has no NTFS partition");
        }
        List<Member> members = [];
        bool writable = false;
        foreach (NtfsPartitions.Partition part in partitions) {
            SliceStream volume = new(disk, part.Start, part.Length);
            string prefix = partitions.Count == 1 ? "" : $"partition-{part.Number}/";
            if (prefix.Length > 0) members.Add(new(prefix[..^1], 0, () => Stream.Null, true));
            new NtfsVolume(volume).List(prefix, members, check);
            writable = part.Number == 0 && Authored(volume, members, check);
        }
        return new(members, writable);
    }

    internal static ReadOnlySpan<byte> Signature => "Scarlett NTFS v1"u8;
    internal const int Stamp = 512, PrefixLength = Stamp + 16, Digest = PrefixLength + 8;
    private static bool Authored(Stream volume, List<Member> members, Action check) {
        if (volume.Length < 4096) {
            return false;
        }
        byte[] first = new byte[1024], backup = new byte[512];
        ReadAt(volume, 0, first);
        if (!first.AsSpan(Stamp, 16).SequenceEqual(Signature)) {
            return false;
        }
        long end = I64(first, PrefixLength);
        if (end < 4 * 1024 * 1024 || end % NtfsRecords.Cluster != 0 || end > volume.Length - 512 ||
            volume.Length % NtfsRecords.Cluster != 0 || I64(first, 40) != volume.Length / 512 - 1) {
            return false;
        }
        ReadAt(volume, volume.Length - 512, backup);
        if (!first.AsSpan(0, 512).SequenceEqual(backup)) {
            return false;
        }
        byte[] expected = first.AsSpan(Digest, 32).ToArray();
        // The stamp itself is writable. Validate it against the complete
        // metadata produced for this catalogue before trusting its range.
        try {
            NtfsWriter canonical = new(members, check);
            if (end != canonical.MetadataLength || !canonical.WriteMetadata(null).AsSpan().SequenceEqual(expected)) {
                return false;
            }
        } catch (Exception error) when (error is InvalidDataException or NotSupportedException or ArgumentException or OverflowException) {
            return false;
        }
        first.AsSpan(Digest, 32).Clear();
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(first);
        byte[] buffer = new byte[128 * 1024];
        for (long pos = first.Length; pos < end;) {
            check();
            int n = (int)Math.Min(buffer.Length, end - pos);
            ReadAt(volume, pos, buffer.AsSpan(0, n));
            hash.AppendData(buffer, 0, n);
            pos += n;
        }
        return hash.GetHashAndReset().AsSpan().SequenceEqual(expected);
    }

}
