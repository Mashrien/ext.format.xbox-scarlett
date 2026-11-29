// SPDX-License-Identifier: GPL-3.0-only
// The RPF9 type map and hash conventions follow game-archive-stream and Two-Play/openRAGE.
using System.Buffers.Binary;
using System.Numerics;
using System.Text;

namespace Scarlett;

internal sealed record RpfName(byte Type, uint? Hash32, ulong? Hash64, int? UnresolvedSlot = null) {
    private static readonly string[] BuiltIn = "rpf mf dr ft dd td bn bd pd bs sd mt sc cs datb bdr bdd bft vert".Split(' ');
    private static readonly string[] Registered = (".mrf .cut .gfx cd ld pmd pm ed pt map typ ch ldb jd ad nv nvs pl nd vr wr nh fd as sm script " +
        "ascript sma .iasf fc lfc cg asd .rdb fbs cps sp tsl mmd fid msk hdat nmd smm ascd rd smam ldbmt nmd kit cgc cov").Split(' ');
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    private static string Extension(byte type) {
        if (type == 0) return "rpf";
        if (type < BuiltIn.Length) return "#" + BuiltIn[type];
        if (type >= 64 && type - 64 < Registered.Length) {
            string suffix = Registered[type - 64];
            return suffix[0] == '.' ? suffix[1..] : "#" + suffix;
            }
        return type == 255 ? "bin" : $"type{type}";
        }

    private static byte FindType(string extension) {
        if (extension == "rpf") return 0;
        bool family = extension.Length > 1 && extension[0] is '#' or 'z' or 'i';
        string suffix = family ? extension[1..] : "";
        int found = family ? Array.IndexOf(BuiltIn, suffix, 1) : -1;
        if (found >= 0) return (byte)found;
        for (int i = 0; i < Registered.Length; i++) {
            string value = Registered[i];
            if (value[0] == '.' ? value.AsSpan(1).SequenceEqual(extension) : value == suffix) return (byte)(64 + i);
            }
        return 255;
        }

    internal string Display(int slot) => FormattableString.Invariant($"entries/{slot:D8}_{Hash64:x16}_{Hash32:x8}.{Extension(Type)}");

    internal static RpfName FromPath(string path, bool useExtension = true) {
        byte[] bytes = Utf8.GetBytes(path);
        for (int i = 0; i < bytes.Length; i++) {
            byte b = bytes[i];
            if (b is >= (byte)'A' and <= (byte)'Z') bytes[i] = (byte)(b + 32);
            else if (b == '\\') bytes[i] = (byte)'/';
            }
        int dot = Array.LastIndexOf(bytes, (byte)'.');
        byte type = useExtension && dot > Array.LastIndexOf(bytes, (byte)'/') ? FindType(Utf8.GetString(bytes.AsSpan(dot + 1))) : (byte)255;
        ReadOnlySpan<byte> key = type == 255 ? bytes : bytes.AsSpan(0, dot);
        return new(type, Jenkins(key), Murmur(key));
        }

    internal bool Matches(RpfName typed, RpfName full) {
        RpfName candidate = full;
        if (typed.Type != 255 && Type != 255) {
            if (Type != typed.Type && Extension(Type) != Extension(typed.Type)) return false;
            candidate = typed;
            }
        return (Hash32.HasValue || Hash64.HasValue) &&
            (!Hash32.HasValue || Hash32 == candidate.Hash32) && (!Hash64.HasValue || Hash64 == candidate.Hash64);
        }

    private static uint Jenkins(ReadOnlySpan<byte> key) {
        if (!key.IsEmpty && key[0] == '"') {
            key = key[1..];
            int end = key.IndexOf((byte)'"');
            if (end >= 0) key = key[..end];
            }
        uint hash = 0;
        foreach (byte b in key) {
            hash += b;
            hash += hash << 10;
            hash ^= hash >> 6;
            }
        hash += hash << 3;
        hash ^= hash >> 11;
        return hash + (hash << 15);
        }

    private static ulong Mix1(ulong n) => BitOperations.RotateLeft(n * 0x87c37b91114253d5, 31) * 0x4cf5ad432745937f;
    private static ulong Mix2(ulong n) => BitOperations.RotateLeft(n * 0x4cf5ad432745937f, 33) * 0x87c37b91114253d5;
    private static ulong Finish(ulong n) {
        n = (n ^ (n >> 33)) * 0xff51afd7ed558ccd;
        n = (n ^ (n >> 33)) * 0xc4ceb9fe1a85ec53;
        return n ^ (n >> 33);
        }

    private static ulong Murmur(ReadOnlySpan<byte> bytes) {
        ulong h1 = 0, h2 = 0, length = (byte)bytes.Length;
        while (bytes.Length >= 16) {
            h1 ^= Mix1(BinaryPrimitives.ReadUInt64LittleEndian(bytes));
            h1 = (BitOperations.RotateLeft(h1, 27) + h2) * 5 + 0x52dce729;
            h2 ^= Mix2(BinaryPrimitives.ReadUInt64LittleEndian(bytes[8..]));
            h2 = (BitOperations.RotateLeft(h2, 31) + h1) * 5 + 0x38495ab5;
            bytes = bytes[16..];
            }
        Span<byte> tail = stackalloc byte[16];
        tail.Clear();
        bytes.CopyTo(tail);
        h1 ^= Mix1(BinaryPrimitives.ReadUInt64LittleEndian(tail));
        h2 ^= Mix2(BinaryPrimitives.ReadUInt64LittleEndian(tail[8..]));
        h1 ^= length;
        h2 ^= length;
        h1 += h2;
        return Finish(h1) + Finish(h2 + h1);
        }
    }
