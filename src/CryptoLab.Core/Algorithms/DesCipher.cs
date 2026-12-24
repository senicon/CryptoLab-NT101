using System.Buffers.Binary;
using CryptoLab.Core.Models;

namespace CryptoLab.Core.Algorithms;

/// <summary>FIPS 46-3 DES. Table positions count from one at the most significant bit.</summary>
public static class DesCipher
{
    private static readonly int[] IP =
    [
        58,50,42,34,26,18,10, 2, 60,52,44,36,28,20,12, 4,
        62,54,46,38,30,22,14, 6, 64,56,48,40,32,24,16, 8,
        57,49,41,33,25,17, 9, 1, 59,51,43,35,27,19,11, 3,
        61,53,45,37,29,21,13, 5, 63,55,47,39,31,23,15, 7
    ];

    private static readonly int[] InverseIP =
    [
        40, 8,48,16,56,24,64,32, 39, 7,47,15,55,23,63,31,
        38, 6,46,14,54,22,62,30, 37, 5,45,13,53,21,61,29,
        36, 4,44,12,52,20,60,28, 35, 3,43,11,51,19,59,27,
        34, 2,42,10,50,18,58,26, 33, 1,41, 9,49,17,57,25
    ];

    private static readonly int[] PC1 =
    [
        57,49,41,33,25,17, 9,  1,58,50,42,34,26,18,
        10, 2,59,51,43,35,27, 19,11, 3,60,52,44,36,
        63,55,47,39,31,23,15,  7,62,54,46,38,30,22,
        14, 6,61,53,45,37,29, 21,13, 5,28,20,12, 4
    ];

    private static readonly int[] PC2 =
    [
        14,17,11,24, 1, 5,  3,28,15, 6,21,10,
        23,19,12, 4,26, 8, 16, 7,27,20,13, 2,
        41,52,31,37,47,55, 30,40,51,45,33,48,
        44,49,39,56,34,53, 46,42,50,36,29,32
    ];

    private static readonly int[] ShiftSchedule = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

    private static readonly int[] E =
    [
        32, 1, 2, 3, 4, 5,  4, 5, 6, 7, 8, 9,
         8, 9,10,11,12,13, 12,13,14,15,16,17,
        16,17,18,19,20,21, 20,21,22,23,24,25,
        24,25,26,27,28,29, 28,29,30,31,32, 1
    ];

    private static readonly int[] P =
    [
        16, 7,20,21,29,12,28,17,  1,15,23,26, 5,18,31,10,
         2, 8,24,14,32,27, 3, 9, 19,13,30, 6,22,11, 4,25
    ];

    // Four rows per S-box. The two outer bits select a row, the inner four a column.
    private static readonly byte[][] SBoxes =
    [
        [
            14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7,
             0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8,
             4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0,
            15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13
        ],
        [
            15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10,
             3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5,
             0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15,
            13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9
        ],
        [
            10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8,
            13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1,
            13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7,
             1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12
        ],
        [
             7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15,
            13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9,
            10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4,
             3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14
        ],
        [
             2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9,
            14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6,
             4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14,
            11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3
        ],
        [
            12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11,
            10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8,
             9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6,
             4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13
        ],
        [
             4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1,
            13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6,
             1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2,
             6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12
        ],
        [
            13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7,
             1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2,
             7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8,
             2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11
        ]
    ];

    public static DesResult Encrypt(byte[] plaintext, byte[] key, CipherBlockMode mode = CipherBlockMode.ECB,
        PaddingScheme padding = PaddingScheme.PKCS7, byte[]? iv = null) =>
        Process(plaintext, key, mode, padding, iv, decrypt: false);

    public static DesResult Decrypt(byte[] ciphertext, byte[] key, CipherBlockMode mode = CipherBlockMode.ECB,
        PaddingScheme padding = PaddingScheme.PKCS7, byte[]? iv = null) =>
        Process(ciphertext, key, mode, padding, iv, decrypt: true);

    private static DesResult Process(byte[] input, byte[] key, CipherBlockMode mode,
        PaddingScheme padding, byte[]? iv, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 8)
            throw new ArgumentException("DES requires an 8-byte key.", nameof(key));
        if (mode is not (CipherBlockMode.ECB or CipherBlockMode.CBC))
            throw new ArgumentOutOfRangeException(nameof(mode));

        var steps = new List<TraceStep>();
        ulong[] keys = GenerateSubkeys(BinaryPrimitives.ReadUInt64BigEndian(key), steps);
        var (output, initial) = BlockModes.Process(input, 8, mode, padding, iv, decrypt, steps,
            (block, inverse, trace) => TransformBlock(block, keys, inverse, trace));
        return new(output, initial, steps);
    }

    private static ulong Permute(ulong input, int width, int[] table)
    {
        ulong output = 0;
        foreach (int position in table)
        {
            ulong bit = (input >> (width - position)) & 1;
            output = (output << 1) | bit;
        }
        return output;
    }

    private static uint Rotate28(uint half, int shift) =>
        ((half << shift) | (half >> (28 - shift))) & 0x0FFFFFFF;

    private static ulong[] GenerateSubkeys(ulong key, List<TraceStep> steps)
    {
        ulong selected = Permute(key, 64, PC1);
        uint c = (uint)(selected >> 28);
        uint d = (uint)(selected & 0x0FFFFFFF);
        steps.Add(new("PC1", $"{selected:X14}"));
        steps.Add(new("C0/D0", $"C0 = {c:X7}, D0 = {d:X7}"));

        var keys = new ulong[16];
        for (int i = 0; i < keys.Length; i++)
        {
            c = Rotate28(c, ShiftSchedule[i]);
            d = Rotate28(d, ShiftSchedule[i]);
            keys[i] = Permute(((ulong)c << 28) | d, 56, PC2);
            steps.Add(new($"K{i + 1}", $"{keys[i]:X12}"));
        }
        return keys;
    }

    private static uint Substitute(ulong input)
    {
        uint output = 0;
        for (int i = 0; i < 8; i++)
        {
            int group = (int)((input >> (42 - i * 6)) & 0x3F);
            int row = ((group >> 4) & 2) | (group & 1);
            int col = (group >> 1) & 15;
            output = (output << 4) | SBoxes[i][row * 16 + col];
        }
        return output;
    }

    private static byte[] TransformBlock(byte[] block, ulong[] keys, bool inverse, List<TraceStep>? trace)
    {
        ulong initial = Permute(BinaryPrimitives.ReadUInt64BigEndian(block), 64, IP);
        uint left = (uint)(initial >> 32);
        uint right = (uint)initial;
        trace?.Add(new("IP", $"{initial:X16}"));
        trace?.Add(new("L0/R0", $"L0 = {left:X8}, R0 = {right:X8}"));

        for (int round = 1; round <= 16; round++)
        {
            int keyNumber = inverse ? 17 - round : round;
            ulong expanded = Permute(right, 32, E);
            ulong mixed = expanded ^ keys[keyNumber - 1];
            uint substituted = Substitute(mixed);
            uint f = (uint)Permute(substituted, 32, P);
            (left, right) = (right, left ^ f);
            trace?.Add(new($"Round {round}",
                $"E(R) = {expanded:X12}, XOR K{keyNumber} = {mixed:X12}\n" +
                $"S-box = {substituted:X8}, P = {f:X8}\n" +
                $"L{round} = {left:X8}, R{round} = {right:X8}"));
        }

        ulong swapped = ((ulong)right << 32) | left;
        ulong final = Permute(swapped, 64, InverseIP);
        trace?.Add(new("R16L16", $"{swapped:X16}"));
        trace?.Add(new("IP^-1", $"{final:X16}"));
        byte[] output = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(output, final);
        return output;
    }
}
