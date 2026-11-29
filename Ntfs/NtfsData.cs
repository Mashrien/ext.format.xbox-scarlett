using static Scarlett.NtfsBinary;

namespace Scarlett;

internal sealed class NtfsData {
    private readonly record struct Run(long Start, long End, long DiskOffset);
    private readonly List<Run> runs = [];
    private readonly Stream disk;
    private byte[]? resident;
    private long initialized;
    private bool unsupported;
    internal long Length { get; private set; }

    internal NtfsData(Stream disk, IEnumerable<byte[]> attributes, int cluster, long limit) {
        this.disk = disk;
        byte[][] ordered = attributes.OrderBy(a => a[8] == 0 ? 0 : I64(a, 16)).ToArray();
        if (ordered.Length == 0) {
            throw Bad("missing DATA stream");
        }
        if (ordered[0][8] == 0) {
            if (ordered.Length != 1) {
                throw Bad("resident stream extents");
            }
            resident = ResidentValue(ordered[0]).ToArray();
            Length = resident.Length;
            unsupported = (U16(ordered[0], 12) & 0x40ff) != 0;
            return;
        }
        Length = I64(ordered[0], 48);
        initialized = I64(ordered[0], 56);
        if (Length < 0 || initialized < 0 || initialized > Length) {
            throw Bad("stream length");
        }
        long nextVcn = 0;
        foreach (byte[] attr in ordered) {
            if (attr[8] != 1 || I64(attr, 16) != nextVcn) {
                throw Bad("discontinuous stream extents");
            }
            if ((U16(attr, 12) & 0x40ff) != 0) unsupported = true;
            int at = U16(attr, 32);
            if (at < 64 || at >= attr.Length) {
                throw Bad("mapping pair offset");
            }
            long lcn = 0;
            while (at < attr.Length && attr[at] != 0) {
                int lengthBytes = attr[at] & 15, offsetBytes = attr[at++] >> 4;
                if (lengthBytes is < 1 or > 8 || offsetBytes > 8 || lengthBytes + offsetBytes > attr.Length - at)
                    throw Bad("mapping pair width");
                long count = Number(attr.AsSpan(at, lengthBytes), false);
                at += lengthBytes;
                if (count <= 0) {
                    throw Bad("empty mapping pair");
                }
                long physical = -1;
                if (offsetBytes != 0) {
                    lcn = checked(lcn + Number(attr.AsSpan(at, offsetBytes), true));
                    if (lcn < 0 || lcn > limit / cluster - count) {
                        throw Bad("physical run bounds");
                    }
                    physical = checked(lcn * cluster);
                }
                at += offsetBytes;
                long start = checked(nextVcn * cluster);
                nextVcn = checked(nextVcn + count);
                AddRun(start, checked(nextVcn * cluster), physical);
            }
            if (at >= attr.Length || I64(attr, 24) != nextVcn - 1) {
                throw Bad("stream extent end");
            }
        }
        if (Length > checked(nextVcn * cluster)) {
            throw Bad("stream length beyond allocation");
        }
    }

    private void AddRun(long start, long end, long physical) {
        if (runs.Count > 0) {
            Run previous = runs[^1];
            bool bothSparse = previous.DiskOffset < 0 && physical < 0;
            bool contiguous = previous.DiskOffset >= 0 && physical == previous.DiskOffset + (previous.End - previous.Start);
            if (bothSparse || contiguous) {
                runs[^1] = previous with { End = end };
                return;
            }
        }
        if (runs.Count >= PluginProtocol.MaxMessageBytes / 24) {
            throw Bad("too many DATA extents");
        }
        runs.Add(new(start, end, physical));
    }

    private static long Number(ReadOnlySpan<byte> bytes, bool signed) {
        long value = signed && (bytes[^1] & 128) != 0 ? -1 : 0;
        for (int i = bytes.Length - 1; i >= 0; i--) value = (value << 8) | bytes[i];
        return value;
    }

    internal Stream Open() {
        if (unsupported) {
            throw new NotSupportedException("NTFS compressed or encrypted stream");
        }
        return resident != null ? new MemoryStream(resident, false) : new Reader(this);
    }

    private sealed class Reader(NtfsData data) : Stream {
        private long position;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position {
            get => position;
            set {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                position = value;
            }
        }
        public override long Seek(long offset, SeekOrigin origin) => Position = origin switch {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => checked(Position + offset),
            SeekOrigin.End => checked(Length + offset),
            _ => throw new ArgumentOutOfRangeException(nameof(origin))
        };
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer) {
            if (position >= Length || buffer.IsEmpty) {
                return 0;
            }
            int total = (int)Math.Min(buffer.Length, Length - position);
            int count = (int)Math.Clamp(data.initialized - position, 0L, total);
            int lo = 0, hi = data.runs.Count;
            while (lo < hi) {
                int mid = lo + (hi - lo) / 2;
                if (data.runs[mid].End <= position) lo = mid + 1;
                else hi = mid;
            }
            int done = 0;
            while (done < count) {
                Run run = data.runs[lo++];
                int n = (int)Math.Min(count - done, run.End - position - done);
                Span<byte> part = buffer.Slice(done, n);
                if (run.DiskOffset < 0) part.Clear();
                else ReadAt(data.disk, checked(run.DiskOffset + (position + done - run.Start)), part);
                done += n;
            }
            buffer.Slice(count, total - count).Clear();
            position += total;
            return total;
        }
        public override void Flush() { }
        public override void Write(byte[] b, int off, int len) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
