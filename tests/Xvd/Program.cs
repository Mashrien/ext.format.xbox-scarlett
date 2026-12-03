// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.Security.Cryptography;
using Scarlett;

internal static class Program
{
    private const int Page = 4096, Block = 170 * Page;
    private static readonly byte[] TestKey = Enumerable.Range(0, 32).Select(i => (byte)(7 * i + 3)).ToArray();

    private static void Main(string[] args)
    {
        if (args.Contains("--cpu-checks")) {
            XvdCpuChecks.Run(args.Contains("--benchmark"));
            return;
            }
        // IEEE 1619-2007 XTS-AES vector 1, with all-zero key, tweak and plaintext.
        byte[] cipherText = Convert.FromHexString("917CF69EBD68B2EC9B9FE9A3EADDA692CD43D2F59598ED858C02C2652FBF922E");
        using (var cipher = new XvdXts(new byte[32]))
            cipher.Decrypt(cipherText, new byte[16]);
        Require(cipherText.All(v => v == 0), "IEEE 1619 vector");
        TestDynamic();
        TestCikAndOdk();
        TestRegions();
        TestForeignDescriptors();
        Console.WriteLine("XVD/XVC vectors passed");
    }

    private static void TestDynamic()
    {
        // Three-page BAT-relative offset = one BAT page and two static pages.
        int length = 2 * Page + 3 * Block + 17;
        byte[] image = Header(6 * Page + 2 * Block + 17, 6, length);
        Put32(image, 0x280, 1);
        Put32(image, 0x294, 16);
        Put32(image, 3 * Page, 3 + 170);
        Put32(image, 3 * Page + 4, uint.MaxValue);
        Put32(image, 3 * Page + 8, 3);
        Put32(image, 3 * Page + 12, 3 + 340);
        image.AsSpan(4 * Page, 2 * Page).Fill(0x11);
        image.AsSpan(6 * Page, Block).Fill(0x22);
        image.AsSpan(6 * Page + Block, Block).Fill(0x33);
        image.AsSpan(6 * Page + 2 * Block, 17).Fill(0x44);

        byte[] expected = new byte[length];
        expected.AsSpan(0, 2 * Page).Fill(0x11);
        expected.AsSpan(2 * Page, Block).Fill(0x33);
        expected.AsSpan(2 * Page + 2 * Block, Block).Fill(0x22);
        expected.AsSpan(length - 17).Fill(0x44);
        WithDisk(image, disk => CheckDisk(disk, expected));

        // Same fixture with encrypted BAT and all physical payload pages.
        Array.Resize(ref image, (image.Length + Page - 1) / Page * Page);
        Put32(image, 0x208, 5);
        for (int p = 3; p < image.Length / Page; p++) EncryptPage(image.AsSpan(p * Page, Page), (uint)(p - 3), 1);
        WithEnvironment("SCARLETT_XVD_CIK", Convert.ToHexString(TestKey),
            () => WithDisk(image, disk => CheckDisk(disk, expected)));
    }

    private static void TestCikAndOdk()
    {
        byte[] image = Header(5 * Page, 1, Page);
        byte[] plaintext = Enumerable.Range(0, Page).Select(i => (byte)(i / 5)).ToArray();
        plaintext.CopyTo(image.AsSpan(4 * Page));
        // With a hash tree, the tweak uses the stored data-unit rather than
        // the page's physical index.
        const uint unit = 0x12345678;
        Put32(image, 3 * Page + 20, unit);
        EncryptPage(image.AsSpan(4 * Page, Page), unit, 1);
        SHA256.HashData(image.AsSpan(4 * Page, Page)).AsSpan(0, 20).CopyTo(image.AsSpan(3 * Page));
        SHA256.HashData(image.AsSpan(3 * Page, Page)).CopyTo(image.AsSpan(0x240));
        byte[] testOdk = Enumerable.Repeat((byte)0x81, 32).ToArray();
        using (var aes = Aes.Create())
        {
            aes.Key = testOdk;
            aes.EncryptEcb(TestKey, PaddingMode.None).CopyTo(image.AsSpan(0x34c));
        }
        Put32(image, 0x49c, 7);
        WithEnvironment("SCARLETT_XVD_CIK", null, () =>
        {
            WithEnvironment("SCARLETT_XVD_ODK_7", null,
                () => ExpectFailure<NotSupportedException>(() => WithDisk(image, _ => { })));
            WithEnvironment("SCARLETT_XVD_ODK_7", Convert.ToHexString(testOdk),
                () => WithDisk(image, disk => CheckDisk(disk, plaintext)));
        });
    }

    private static void TestRegions()
    {
        const int descriptor = 4 * Page, first = descriptor + 0xda8;
        byte[] image = Header(7 * Page, 4 | 0x40, 2 * Page);
        Put32(image, 0x284, 1);
        Put32(image, 0x290, Page);
        image[0x470] = 1;
        image[3 * Page] = image[3 * Page + 1] = 1;
        image.AsSpan(descriptor + 0x10, 16).Fill(0x9a);
        Put32(image, descriptor + 0xd14, 2);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(descriptor + 0xd1e), 1);
        Put32(image, first, 5);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(first + 4), 0xffff);
        Put64(image, first + 0x50, 5 * Page);
        Put64(image, first + 0x58, Page);
        Put32(image, first + 0x80, 6);
        Put64(image, first + 0xd0, 6 * Page);
        Put64(image, first + 0xd8, Page);
        image.AsSpan(5 * Page, Page).Fill(0x36);
        image.AsSpan(6 * Page, Page).Fill(0x92);
        byte[] expected = image.AsSpan(5 * Page).ToArray();
        EncryptPage(image.AsSpan(6 * Page, Page), 0, 6);
        string variable = "SCARLETT_XVC_CIK_" + string.Concat(Enumerable.Repeat("9A", 16));
        foreach (uint version in new uint[] { 1, 2 })
        {
            Put32(image, descriptor + 0xd10, version);
            WithEnvironment(variable, null, () => ExpectFailure<NotSupportedException>(() => WithDisk(image, _ => { })));
            WithEnvironment(variable, Convert.ToHexString(TestKey), () => WithDisk(image, disk => CheckDisk(disk, expected)));
        }
        image[3 * Page + 1] = 0;
        WithEnvironment(variable, Convert.ToHexString(TestKey),
            () => ExpectFailure<NotSupportedException>(() => WithDisk(image, _ => { })));
        image[3 * Page + 1] = 1;
        Put64(image, first + 0xd0, 5 * Page);
        ExpectFailure<InvalidDataException>(() => WithDisk(image, _ => { }));
    }

    private static byte[] Header(int fileLength, uint flags, long diskLength)
    {
        byte[] image = new byte[fileLength];
        "msft-xvd"u8.CopyTo(image.AsSpan(0x200));
        Put32(image, 0x208, flags);
        Put32(image, 0x20c, 3);
        Put64(image, 0x218, diskLength);
        Put32(image, 0x298, Block);
        return image;
    }

    private static void TestForeignDescriptors() {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        using FileStream file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
            4096, FileOptions.DeleteOnClose);
        using MemoryStream staged = new MemoryStream();
        Action check = () => { };
        WithEnvironment("SCARLETT_XVC_VERSION", "2", () => XvdFormat.Write(file, [], true, check));
        file.Flush();
        Require(XvdFormat.Open(file, check).CanRewrite, "authored XVC is writable");
        void WriteField(long offset, uint value) {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            RandomAccess.Write(file.SafeFileHandle, bytes, offset);
            }
        void VerifyReadOnly(string label) {
            Require(!XvdFormat.Open(file, check).CanRewrite, label);
            ExpectFailure<NotSupportedException>(() => XvdFormat.Write(staged, [], true, check, file));
            }

        WriteField(3 * Page + 0xd10, 3);
        ExpectFailure<NotSupportedException>(() => XvdFormat.Open(file, check));
        ExpectFailure<NotSupportedException>(() => XvdFormat.Write(staged, [], true, check, file));
        WriteField(3 * Page + 0xd10, 2);

        // A foreign header region can still end at exactly the expected offset.
        // Its start and length must also match before rewriting it.
        WriteField(3 * Page + 0xda8 + 0x50, 1);
        WriteField(3 * Page + 0xda8 + 0x58, 3 * Page - 1);
        VerifyReadOnly("shifted XVC region cannot be rewritten");

        // Reclassifying the descriptor as user data keeps the NTFS disk at the
        // authored offset. A valid NTFS stamp alone cannot authorize rebuilding.
        WriteField(0x28c, Page);
        WriteField(0x290, 0);
        VerifyReadOnly("missing XVC descriptor cannot be rewritten");
        }

    private static void WithDisk(byte[] image, Action<Stream> test)
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
            4096, FileOptions.DeleteOnClose);
        file.Write(image);
        file.Flush();
        var layout = new XvdLayout(file);
        var info = layout.IsXvc ? new XvcDescriptor(file, layout, () => { }) : null;
        using var disk = new XvdDisk(file, layout, info, () => { });
        test(disk);
    }

    private static void CheckDisk(Stream disk, byte[] expected)
    {
        byte[] actual = new byte[expected.Length];
        disk.ReadExactly(actual);
        Require(actual.AsSpan().SequenceEqual(expected), "complete virtual disk");
        disk.Position = expected.Length - 15;
        Require(disk.Read(actual, 0, 32) == 15 && actual.AsSpan(0, 15).SequenceEqual(expected.AsSpan(^15)), "EOF clamp");
    }

    private static void EncryptPage(Span<byte> page, uint dataUnit, uint region)
    {
        // Independent fixture generation following the IEEE 1619 definition.
        byte[] iv = new byte[16];
        Put32(iv, 0, dataUnit);
        Put32(iv, 4, region);
        using var tweakCipher = Aes.Create();
        tweakCipher.Key = TestKey[..16];
        using var dataCipher = Aes.Create();
        dataCipher.Key = TestKey[16..];
        byte[] mask = tweakCipher.EncryptEcb(iv, PaddingMode.None);
        for (int offset = 0; offset < page.Length; offset += 16)
        {
            Span<byte> block = page.Slice(offset, 16);
            for (int i = 0; i < 16; i++) block[i] ^= mask[i];
            dataCipher.EncryptEcb(block, block, PaddingMode.None);
            for (int i = 0; i < 16; i++) block[i] ^= mask[i];
            int carry = 0;
            for (int i = 0; i < 16; i++)
            {
                int next = mask[i] >> 7;
                mask[i] = (byte)((mask[i] << 1) | carry);
                carry = next;
            }
            if (carry != 0) mask[0] ^= 0x87;
        }
    }

    private static void WithEnvironment(string name, string? value, Action check)
    {
        string? old = Environment.GetEnvironmentVariable(name);
        try { Environment.SetEnvironmentVariable(name, value); check(); }
        finally { Environment.SetEnvironmentVariable(name, old); }
    }

    private static void ExpectFailure<T>(Action test) where T : Exception
    {
        try { test(); }
        catch (T) { return; }
        throw new Exception($"Expected {typeof(T).Name}.");
    }

    private static void Require(bool condition, string test)
    {
        if (!condition) throw new Exception($"Failed {test}.");
    }
    private static void Put32(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
    private static void Put64(byte[] bytes, int offset, long value) =>
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(offset), value);
}
