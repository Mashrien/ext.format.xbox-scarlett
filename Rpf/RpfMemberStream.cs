// SPDX-License-Identifier: GPL-3.0-only
using System.IO.Compression;

namespace Scarlett;

internal enum RpfCodec { Stored, Deflate, Zlib }
internal readonly record struct RpfSegment(long Offset, long Stored, long Length, RpfCodec Codec);

internal abstract class RpfReadStream : Stream {
    public override bool CanRead => true;
    public override bool CanWrite => false;
    public override bool CanSeek => false;
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    }

internal sealed class RpfSegmentStream(FileStream file, long payload, RpfSegment segment, RpfPattern? encryption, long start = 0) : RpfReadStream {
    private long position = start;
    public override long Length => segment.Stored;
    public override long Position { get => position; set => throw new NotSupportedException(); }
    public override int Read(Span<byte> buffer) {
        if (buffer.IsEmpty) return 0;
        int requested = (int)Math.Min(buffer.Length, Length - position);
        if (requested == 0) {
            // A decoder which still needs input after consuming its entire native extent
            // has encountered a truncated stream, even if it produced the declared length.
            if (segment.Codec != RpfCodec.Stored) throw new InvalidDataException("Incomplete RPF9 compressed stream.");
            return 0;
            }
        // DeflateStream buffers input. Keep the last required byte (or the last
        // alignment block for raw DEFLATE) for a separate read. Completion
        // before that read proves the declared extent has trailing data.
        int tail = segment.Codec switch { RpfCodec.Zlib => 1, RpfCodec.Deflate => 16, _ => 0 };
        long beforeTail = Length - tail - position;
        if (beforeTail > 0) requested = (int)Math.Min(requested, beforeTail);
        long at = segment.Offset + position;
        int n = RandomAccess.Read(file.SafeFileHandle, buffer[..requested], payload + at);
        if (n == 0) throw new EndOfStreamException();
        encryption?.Apply(at, buffer[..n]);
        position += n;
        return n;
        }
    }

internal sealed class RpfMemberStream(FileStream file, long payload, long length, RpfSegment[] segments, RpfPattern? encryption, Action check) : RpfReadStream {
    private long position, remaining;
    private int index;
    private Stream? current;
    private RpfSegmentStream? packedStream;
    private readonly long[] ends = SegmentEnds(segments);
    public override long Length => length;
    public override bool CanSeek => true;
    public override long Position { get => position; set => Seek(value, SeekOrigin.Begin); }

    private static long[] SegmentEnds(RpfSegment[] segments) {
        var result = new long[segments.Length];
        long end = 0;
        for (int i = 0; i < segments.Length; i++) {
            end = checked(end + segments[i].Length);
            result[i] = end;
            }
        return result;
        }

    public override long Seek(long offset, SeekOrigin origin) {
        long target = origin switch {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => checked(position + offset),
            SeekOrigin.End => checked(length + offset),
            _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
        ArgumentOutOfRangeException.ThrowIfNegative(target);
        if (target == position) return target;
        if (target >= length) {
            current?.Dispose();
            current = null;
            index = segments.Length;
            position = target;
            return target;
            }

        // Seek to the containing native chunk. Only that chunk's decoder may need
        // to replay bytes. Stored ranges, including CTR-encrypted ones, jump directly.
        int found = Array.BinarySearch(ends, target);
        int dest = found >= 0 ? found + 1 : ~found;
        while (dest < ends.Length && ends[dest] <= target) dest++;
        long start = dest == 0 ? 0 : ends[dest - 1];
        var segment = segments[dest];
        if (index != dest || position > target || segment.Codec == RpfCodec.Stored) {
            current?.Dispose();
            current = null;
            index = dest;
            position = start;
            if (segment.Codec == RpfCodec.Stored) {
                current = packedStream = new RpfSegmentStream(file, payload, segment, encryption, target - start);
                remaining = ends[dest] - target;
                position = target;
                return target;
                }
            }
        Streams.CopyExactly(this, Stream.Null, target - position, check);
        return target;
        }

    public override int Read(Span<byte> buffer) {
        if (buffer.IsEmpty) return 0;
        while (index < segments.Length) {
            check();
            var segment = segments[index];
            if (current == null) {
                remaining = segment.Length;
                var packed = packedStream = new RpfSegmentStream(file, payload, segment, encryption);
                current = segment.Codec switch {
                    RpfCodec.Zlib => new ZLibStream(packed, CompressionMode.Decompress),
                    RpfCodec.Deflate => new DeflateStream(packed, CompressionMode.Decompress),
                    _ => packed
                    };
                }
            int n = 0;
            if (remaining > 0) {
                n = current.Read(buffer[..(int)Math.Min(remaining, buffer.Length)]);
                if (n == 0) throw new InvalidDataException("RPF9 chunk decoded fewer bytes than declared.");
                remaining -= n;
                position += n;
                }
            if (remaining == 0) {
                if (current.ReadByte() >= 0) throw new InvalidDataException("RPF9 chunk decoded more bytes than declared.");
                if (packedStream!.Position != segment.Stored) throw new InvalidDataException("RPF9 compressed stream has trailing data.");
                current.Dispose();
                current = null;
                index++;
                }
            if (n != 0) return n;
            }
        return 0;
        }

    protected override void Dispose(bool disposing) {
        if (disposing) current?.Dispose();
        base.Dispose(disposing);
        }
    }
