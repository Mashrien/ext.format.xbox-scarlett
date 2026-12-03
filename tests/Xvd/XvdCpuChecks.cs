// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using Scarlett;

internal static class XvdCpuChecks {
    internal static void Run(bool benchmark) {
        TestXor();
        TestXts();
        Console.WriteLine($"XVD CPU checks passed (Vector256={Vector256.IsHardwareAccelerated}, Vector128={Vector128.IsHardwareAccelerated}).");
        if (benchmark) {
            BenchmarkXor();
            }
        }

    private static void TestXor() {
        Random random = new Random(20261202);
        int[] lengths = [0, 1, 2, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 127, 128, 129, 255, 256, 257, 4095, 4096, 4097];
        foreach (int length in lengths) {
            foreach (int offset in new int[] { 0, 1, 3, 7, 15, 16, 31, 33 }) {
                byte[] actual = new byte[length + 96];
                byte[] masks = new byte[length + 96];
                random.NextBytes(actual);
                random.NextBytes(masks);
                byte[] expected = actual.ToArray();
                byte[] originalMasks = masks.ToArray();
                ScalarXor(expected.AsSpan(offset, length), masks.AsSpan(35 - offset, length));
                XvdXts.XorInPlace(actual.AsSpan(offset, length), masks.AsSpan(35 - offset, length));
                Require(actual.AsSpan().SequenceEqual(expected), $"XOR length {length}, offset {offset}, including guard bytes");
                Require(masks.AsSpan().SequenceEqual(originalMasks), "XOR leaves masks unchanged");
                }
            }
        }

    private static void TestXts() {
        byte[] knownCiphertext = Convert.FromHexString("917CF69EBD68B2EC9B9FE9A3EADDA692CD43D2F59598ED858C02C2652FBF922E");
        using (XvdXts cipher = new XvdXts(new byte[32])) {
            cipher.Decrypt(knownCiphertext, new byte[16]);
            }
        Require(knownCiphertext.AsSpan().SequenceEqual(new byte[32]), "IEEE 1619 vector 1");

        Random random = new Random(1619);
        byte[] key = new byte[32];
        byte[] tweak = new byte[16];
        random.NextBytes(key);
        using XvdXts xts = new XvdXts(key);
        foreach (int length in new int[] { 16, 32, 48, 64, 496, 4080, 4096 }) {
            foreach (int offset in new int[] { 0, 1, 7, 31 }) {
                byte[] actual = new byte[length + 64];
                random.NextBytes(actual);
                random.NextBytes(tweak);
                byte[] expected = actual.ToArray();
                EncryptReference(actual.AsSpan(offset, length), key, tweak);
                xts.Decrypt(actual.AsSpan(offset, length), tweak);
                Require(actual.AsSpan().SequenceEqual(expected), $"XTS roundtrip length {length}, offset {offset}, including guard bytes");
                }
            }
        foreach (int length in new int[] { 0, 1, 15, 17, 4097, 4112 }) {
            byte[] invalid = new byte[length];
            random.NextBytes(invalid);
            byte[] original = invalid.ToArray();
            bool rejected = false;
            try {
                xts.Decrypt(invalid, tweak);
                }
            catch (ArgumentException) {
                rejected = true;
                }
            Require(rejected && invalid.AsSpan().SequenceEqual(original), $"XTS rejects length {length} before mutation");
            }
        }

    private static void EncryptReference(Span<byte> data, byte[] key, byte[] tweak) {
        using Aes tweakCipher = Aes.Create();
        using Aes dataCipher = Aes.Create();
        tweakCipher.Key = key[..16];
        dataCipher.Key = key[16..];
        byte[] mask = tweakCipher.EncryptEcb(tweak, PaddingMode.None);
        // This independent fixture processes one AES block at a time and advances
        // the little-endian GF(2^128) tweak byte by byte, unlike the bulk decryptor.
        for (int offset = 0; offset < data.Length; offset += 16) {
            Span<byte> block = data.Slice(offset, 16);
            ScalarXor(block, mask);
            dataCipher.EncryptEcb(block, block, PaddingMode.None);
            ScalarXor(block, mask);
            int carry = 0;
            for (int index = 0; index < mask.Length; index++) {
                int next = mask[index] >> 7;
                mask[index] = (byte)((mask[index] << 1) | carry);
                carry = next;
                }
            if (carry != 0) {
                mask[0] ^= 0x87;
                }
            }
        }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ScalarXor(Span<byte> data, ReadOnlySpan<byte> mask) {
        for (int index = 0; index < data.Length; index++) {
            data[index] ^= mask[index];
            }
        }

    private static void BenchmarkXor() {
        const int iterations = 200_000;
        byte[] data = new byte[4096];
        byte[] mask = new byte[4096];
        new Random(1619).NextBytes(mask);
        for (int iteration = 0; iteration < 10_000; iteration++) {
            ScalarXor(data, mask);
            XvdXts.XorInPlace(data, mask);
            }
        double[] scalar = new double[5];
        double[] vector = new double[5];
        for (int sample = 0; sample < scalar.Length; sample++) {
            Stopwatch timer = Stopwatch.StartNew();
            for (int iteration = 0; iteration < iterations; iteration++) {
                ScalarXor(data, mask);
                }
            scalar[sample] = timer.Elapsed.TotalMilliseconds;
            timer.Restart();
            for (int iteration = 0; iteration < iterations; iteration++) {
                XvdXts.XorInPlace(data, mask);
                }
            vector[sample] = timer.Elapsed.TotalMilliseconds;
            }
        Array.Sort(scalar);
        Array.Sort(vector);
        Require(data.AsSpan().SequenceEqual(new byte[data.Length]), "benchmark even XOR count");
        Console.WriteLine($"4096-byte XOR, {iterations:N0} iterations, median of 5: scalar {scalar[2]:F2} ms, SIMD {vector[2]:F2} ms ({scalar[2] / vector[2]:F2}x kernel speedup; not end-to-end).");
        }

    private static void Require(bool condition, string message) {
        if (!condition) {
            throw new InvalidOperationException(message);
            }
        }
    }
