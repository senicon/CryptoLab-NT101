using System.Text;
using CryptoLab.Core.Models;

namespace CryptoLab.Core.Algorithms;

/// <summary>FIPS 197 AES. A state column holds one consecutive four-byte word.</summary>
public static class AesCipher
{
    private static readonly byte[] SBox = new byte[256];
    private static readonly byte[] InvSBox = new byte[256];
    private static readonly byte[] Rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

    static AesCipher()
    {
        // Compute the two lookup tables once from the field inverse and affine map.
        for (int i = 0; i < 256; i++)
        {
            byte x = FieldInverse((byte)i);
            byte y = (byte)(x ^ RotateByte(x, 1) ^ RotateByte(x, 2) ^
                            RotateByte(x, 3) ^ RotateByte(x, 4) ^ 0x63);
            SBox[i] = y;
            InvSBox[y] = (byte)i;
        }
    }

    public static AesResult Encrypt(byte[] plaintext, byte[] key, CipherBlockMode mode = CipherBlockMode.ECB,
        PaddingScheme? padding = null, byte[]? iv = null) =>
        Process(plaintext, key, mode, padding, iv, decrypt: false);

    public static AesResult Decrypt(byte[] ciphertext, byte[] key, CipherBlockMode mode = CipherBlockMode.ECB,
        PaddingScheme? padding = null, byte[]? iv = null) =>
        Process(ciphertext, key, mode, padding, iv, decrypt: true);

    private static AesResult Process(byte[] input, byte[] key, CipherBlockMode mode,
        PaddingScheme? padding, byte[]? iv, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("AES requires a 16-, 24- or 32-byte key.", nameof(key));

        padding ??= mode == CipherBlockMode.CTR ? PaddingScheme.None : PaddingScheme.PKCS7;
        var steps = new List<TraceStep>();
        var keys = KeyExpansion(key, steps);
        var (output, initial) = BlockModes.Process(input, 16, mode, padding.Value, iv, decrypt, steps,
            (block, inverse, trace) => TransformBlock(block, keys, inverse, trace));
        return new(output, initial, steps);
    }

    private static byte RotateByte(byte value, int count) =>
        (byte)((value << count) | (value >> (8 - count)));

    private static byte Multiply(byte a, byte b)
    {
        // Multiply polynomials modulo x^8 + x^4 + x^3 + x + 1.
        int product = 0;
        int factor = a;
        while (b != 0)
        {
            if ((b & 1) != 0)
                product ^= factor;
            factor <<= 1;
            if ((factor & 0x100) != 0)
                factor ^= 0x11B;
            b >>= 1;
        }
        return (byte)product;
    }

    private static byte FieldInverse(byte value)
    {
        // x^254 is the inverse for nonzero x and maps 0 to 0 as required.
        byte result = 1;
        for (int power = 254; power > 0; power >>= 1)
        {
            if ((power & 1) != 0)
                result = Multiply(result, value);
            value = Multiply(value, value);
        }
        return result;
    }

    private static List<byte[,]> KeyExpansion(byte[] key, List<TraceStep> steps)
    {
        int nk = key.Length / 4;
        int rounds = nk + 6;
        byte[] expanded = new byte[16 * (rounds + 1)];
        key.CopyTo(expanded, 0);

        Span<byte> word = stackalloc byte[4];
        for (int i = nk; i < expanded.Length / 4; i++)
        {
            expanded.AsSpan(4 * (i - 1), 4).CopyTo(word);
            if (i % nk == 0)
            {
                // RotWord followed by SubWord and the round constant.
                byte first = word[0];
                for (int j = 0; j < 3; j++)
                    word[j] = SBox[word[j + 1]];
                word[3] = SBox[first];
                word[0] ^= Rcon[i / nk - 1];
            }
            else if (nk == 8 && i % nk == 4)
            {
                // AES-256 applies an extra SubWord halfway through each group.
                for (int j = 0; j < 4; j++)
                    word[j] = SBox[word[j]];
            }

            for (int j = 0; j < 4; j++)
                expanded[4 * i + j] = (byte)(expanded[4 * (i - nk) + j] ^ word[j]);
        }

        var keys = new List<byte[,]>();
        for (int round = 0; round <= rounds; round++)
        {
            var matrix = ToState(expanded.AsSpan(round * 16, 16));
            keys.Add(matrix);
            steps.Add(new($"Round Key {round}", MatrixText(matrix)));
        }
        return keys;
    }

    private static byte[,] ToState(ReadOnlySpan<byte> input)
    {
        var state = new byte[4, 4];
        for (int col = 0; col < 4; col++)
            for (int row = 0; row < 4; row++)
                state[row, col] = input[row + 4 * col];
        return state;
    }

    private static byte[] FromState(byte[,] state)
    {
        var bytes = new byte[16];
        for (int col = 0; col < 4; col++)
            for (int row = 0; row < 4; row++)
                bytes[row + 4 * col] = state[row, col];
        return bytes;
    }

    private static string MatrixText(byte[,] state)
    {
        var text = new StringBuilder();
        for (int row = 0; row < 4; row++)
        {
            if (row > 0)
                text.Append('\n');
            for (int col = 0; col < 4; col++)
            {
                if (col > 0)
                    text.Append(' ');
                text.Append(state[row, col].ToString("X2"));
            }
        }
        return text.ToString();
    }

    private static void AddRoundKey(byte[,] state, byte[,] key)
    {
        for (int row = 0; row < 4; row++)
            for (int col = 0; col < 4; col++)
                state[row, col] ^= key[row, col];
    }

    private static void SubBytes(byte[,] state, bool inverse)
    {
        byte[] table = inverse ? InvSBox : SBox;
        for (int row = 0; row < 4; row++)
            for (int col = 0; col < 4; col++)
                state[row, col] = table[state[row, col]];
    }

    private static void ShiftRows(byte[,] state, bool inverse)
    {
        Span<byte> original = stackalloc byte[4];
        for (int row = 1; row < 4; row++)
        {
            for (int col = 0; col < 4; col++)
                original[col] = state[row, col];
            int shift = inverse ? 4 - row : row;
            for (int col = 0; col < 4; col++)
                state[row, col] = original[(col + shift) % 4];
        }
    }

    private static void MixColumns(byte[,] state, bool inverse)
    {
        // Each successive row of the mixing matrix rotates right by one.
        ReadOnlySpan<byte> coefficients = inverse ? [14, 11, 13, 9] : [2, 3, 1, 1];
        Span<byte> column = stackalloc byte[4];
        for (int col = 0; col < 4; col++)
        {
            for (int row = 0; row < 4; row++)
                column[row] = state[row, col];
            for (int row = 0; row < 4; row++)
            {
                byte sum = 0;
                for (int k = 0; k < 4; k++)
                    sum ^= Multiply(column[(row + k) % 4], coefficients[k]);
                state[row, col] = sum;
            }
        }
    }

    private static byte[] TransformBlock(byte[] block, List<byte[,]> keys, bool inverse, List<TraceStep>? trace)
    {
        byte[,] state = ToState(block);
        int rounds = keys.Count - 1;
        AddRoundKey(state, inverse ? keys[rounds] : keys[0]);
        trace?.Add(new("Initial AddRoundKey", MatrixText(state)));

        for (int round = 1; round <= rounds; round++)
        {
            if (inverse)
            {
                ShiftRows(state, inverse: true);
                Record("InvShiftRows");
                SubBytes(state, inverse: true);
                Record("InvSubBytes");
                AddRoundKey(state, keys[rounds - round]);
                Record("AddRoundKey");
                if (round < rounds)
                {
                    MixColumns(state, inverse: true);
                    Record("InvMixColumns");
                }
            }
            else
            {
                SubBytes(state, inverse: false);
                Record("SubBytes");
                ShiftRows(state, inverse: false);
                Record("ShiftRows");
                if (round < rounds)
                {
                    MixColumns(state, inverse: false);
                    Record("MixColumns");
                }
                AddRoundKey(state, keys[round]);
                Record("AddRoundKey");
            }

            void Record(string operation) =>
                trace?.Add(new($"Round {round} {operation}", MatrixText(state)));
        }
        return FromState(state);
    }
}
