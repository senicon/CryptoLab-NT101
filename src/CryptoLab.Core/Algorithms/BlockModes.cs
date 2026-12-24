using System.Security.Cryptography;
using CryptoLab.Core.Models;

namespace CryptoLab.Core.Algorithms;

internal static class BlockModes
{
    internal delegate byte[] TransformBlock(byte[] block, bool inverse, List<TraceStep>? trace);

    /// <summary>CBC chains ciphertext. CTR always encrypts the counter, in both directions.</summary>
    internal static (byte[] Output, byte[]? IV) Process(
        byte[] input, int size, CipherBlockMode mode, PaddingScheme padding, byte[]? iv,
        bool decrypt, List<TraceStep> steps, TransformBlock transform)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode));
        if (!Enum.IsDefined(padding))
            throw new ArgumentOutOfRangeException(nameof(padding));

        if (mode == CipherBlockMode.ECB)
        {
            if (iv is not null)
                throw new ArgumentException("ECB does not use an IV.", nameof(iv));
        }
        else
        {
            if (!decrypt && iv is null)
                iv = RandomNumberGenerator.GetBytes(size);
            if (iv?.Length != size)
                throw new ArgumentException($"Expected a {size}-byte IV.", nameof(iv));
        }

        bool padded = padding == PaddingScheme.PKCS7;
        if (padded && !decrypt)
            input = AddPadding(input, size);
        if ((padded || mode != CipherBlockMode.CTR) && input.Length % size != 0)
            throw new ArgumentException("Expected complete blocks.", nameof(input));

        byte[] chain = iv?.ToArray() ?? [];
        byte[] output = new byte[input.Length];
        for (int offset = 0; offset < input.Length; offset += size)
        {
            var trace = offset == 0 ? steps : null;
            int count = Math.Min(size, input.Length - offset);
            byte[] block = input.AsSpan(offset, count).ToArray();
            if (mode == CipherBlockMode.CTR)
            {
                trace?.Add(new("Counter", Convert.ToHexString(chain)));
                Xor(block, transform(chain, false, trace));
                IncrementCounter(chain);
            }
            else
            {
                if (mode == CipherBlockMode.CBC && !decrypt)
                    Xor(block, chain);
                block = transform(block, decrypt, trace);
                if (mode == CipherBlockMode.CBC)
                {
                    if (decrypt)
                        Xor(block, chain);
                    chain = decrypt ? input.AsSpan(offset, size).ToArray() : block;
                }
            }
            block.CopyTo(output, offset);
        }

        if (padded && decrypt)
            output = RemovePadding(output, size);
        return (output, iv?.ToArray());
    }

    private static void Xor(byte[] data, byte[] mask)
    {
        for (int i = 0; i < data.Length; i++)
            data[i] ^= mask[i];
    }

    private static void IncrementCounter(byte[] counter)
    {
        // The last byte is the least significant byte.
        for (int i = counter.Length - 1; i >= 0; i--)
        {
            counter[i] = unchecked((byte)(counter[i] + 1));
            if (counter[i] != 0)
                break;
        }
    }

    internal static byte[] AddPadding(byte[] input, int size)
    {
        int count = size - input.Length % size;
        byte[] padded = new byte[input.Length + count];
        input.CopyTo(padded, 0);
        padded.AsSpan(input.Length).Fill((byte)count);
        return padded;
    }

    internal static byte[] RemovePadding(byte[] input, int size)
    {
        if (input.Length == 0 || input.Length % size != 0)
            throw new ArgumentException("Missing or incomplete padded block.", nameof(input));

        int count = input[^1];
        if (count == 0 || count > size || input.AsSpan(^count).ContainsAnyExcept((byte)count))
            throw new ArgumentException("Invalid padding bytes.", nameof(input));
        return input[..^count];
    }
}
