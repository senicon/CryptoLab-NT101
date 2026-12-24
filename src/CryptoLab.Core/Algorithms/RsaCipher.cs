using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using CryptoLab.Core.Models;

namespace CryptoLab.Core.Algorithms;

/// <summary>Textbook RSA for classroom demonstrations. Traces include private key material.</summary>
public static class RsaCipher
{
    private static readonly int[] SmallPrimes =
        [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97];
    private static readonly UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    public static bool IsProbablePrime(BigInteger n)
    {
        if (n < 2)
            return false;
        foreach (int p in SmallPrimes)
        {
            if (n % p == 0)
                return n == p;
        }

        // Factor n - 1 = d * 2^s with odd d.
        BigInteger d = n - 1;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            s++;
        }

        for (int round = 0; round < 20; round++)
        {
            BigInteger a = RandomBelow(n - 3) + 2;
            BigInteger x = Power(a, d, n, null);
            if (x == 1 || x == n - 1)
                continue;

            for (int r = 1; r < s && x != n - 1; r++)
                x = x * x % n;
            if (x != n - 1)
                return false;
        }
        return true;
    }

    private static BigInteger RandomBelow(BigInteger limit)
    {
        int bits = checked((int)limit.GetBitLength());
        byte[] bytes = new byte[(bits + 7) / 8];
        BigInteger value;
        do
        {
            RandomNumberGenerator.Fill(bytes);
            bytes[0] &= (byte)(0xFF >> (bytes.Length * 8 - bits));
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        } while (value >= limit);
        return value;
    }

    public static BigInteger GeneratePrime(int bitLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(bitLength, 2);
        BigInteger highBit = BigInteger.One << (bitLength - 1);
        while (true)
        {
            BigInteger candidate = highBit | RandomBelow(highBit) | 1;
            if (IsProbablePrime(candidate))
                return candidate;
        }
    }

    public static (BigInteger Gcd, IReadOnlyList<TraceStep> Steps) GcdWithSteps(BigInteger a, BigInteger b)
    {
        var steps = new List<TraceStep>();
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);
        while (!b.IsZero)
        {
            BigInteger quotient = BigInteger.DivRem(a, b, out var remainder);
            steps.Add(new("Euclid", $"{a} = {quotient} × {b} + {remainder}"));
            (a, b) = (b, remainder);
        }
        steps.Add(new("GCD", a.ToString()));
        return (a, steps);
    }

    public static (BigInteger Inverse, IReadOnlyList<TraceStep> Steps) ModInverseWithSteps(
        BigInteger e, BigInteger phi)
    {
        if (phi <= 1)
            throw new ArgumentOutOfRangeException(nameof(phi));

        var steps = new List<TraceStep>();
        BigInteger previous = phi, current = (e % phi + phi) % phi;
        // Track the coefficient of e in each successive remainder.
        BigInteger oldT = 0, t = 1;
        while (current != 0)
        {
            BigInteger q = BigInteger.DivRem(previous, current, out var remainder);
            BigInteger nextT = oldT - q * t;
            steps.Add(new("Extended Euclid",
                $"{previous} = {q} × {current} + {remainder}, t = {oldT} - {q} × ({t}) = {nextT}"));
            (previous, current) = (current, remainder);
            (oldT, t) = (t, nextT);
        }
        if (previous != 1)
            throw new ArgumentException("No modular inverse exists.", nameof(e));

        BigInteger inverse = (oldT % phi + phi) % phi;
        steps.Add(new("Inverse", $"d = {oldT} mod {phi} = {inverse}"));
        return (inverse, steps);
    }

    public static (BigInteger Result, IReadOnlyList<TraceStep> Steps) ModPowWithSteps(
        BigInteger value, BigInteger exp, BigInteger mod)
    {
        if (mod <= 0)
            throw new ArgumentOutOfRangeException(nameof(mod));
        if (exp < 0)
            throw new ArgumentOutOfRangeException(nameof(exp));
        var steps = new List<TraceStep>();
        return (Power(value, exp, mod, steps), steps);
    }

    private static BigInteger Power(BigInteger value, BigInteger exp, BigInteger mod, List<TraceStep>? steps)
    {
        int bits = checked((int)exp.GetBitLength());
        bool detailed = steps != null && bits <= 64;
        BigInteger factor = (value % mod + mod) % mod;
        BigInteger result = 1 % mod;
        byte[] exponent = exp.ToByteArray(isUnsigned: true, isBigEndian: false);
        if (detailed)
            steps!.Add(new("Square-and-Multiply", $"{value}^{exp} mod {mod}, exp = {exp:B}₂"));

        for (int i = bits - 1; i >= 0; i--)
        {
            bool multiply = (exponent[i / 8] & (1 << (i % 8))) != 0;
            BigInteger square = result * result % mod;
            BigInteger next = multiply ? square * factor % mod : square;
            if (detailed)
            {
                string detail = $"{result}² mod {mod} = {square}";
                if (multiply)
                    detail += $", {square} × {factor} mod {mod} = {next}";
                steps!.Add(new($"Bit {i} = {(multiply ? 1 : 0)}", detail));
            }
            result = next;
        }
        steps?.Add(new("Result", $"Square-and-Multiply ({bits} bits) = {result}"));
        return result;
    }

    public static RsaKeyPair CreateKeyPair(BigInteger p, BigInteger q, BigInteger? preferredE = null)
    {
        if (!IsProbablePrime(p))
            throw new ArgumentException("Expected a prime.", nameof(p));
        if (!IsProbablePrime(q) || p == q)
            throw new ArgumentException("Expected a different prime.", nameof(q));
        return BuildKeyPair(p, q, preferredE);
    }

    public static RsaKeyPair GenerateKeyPair(int keyBits)
    {
        if (keyBits is not (16 or 32 or 64 or 128 or 256 or 512))
            throw new ArgumentOutOfRangeException(nameof(keyBits));

        while (true)
        {
            BigInteger p = GeneratePrime(keyBits / 2);
            BigInteger q = GeneratePrime(keyBits / 2);
            if (p != q && (p * q).GetBitLength() == keyBits)
                return BuildKeyPair(p, q, null);
        }
    }

    private static RsaKeyPair BuildKeyPair(BigInteger p, BigInteger q, BigInteger? preferredE)
    {
        BigInteger n = p * q;
        BigInteger phi = (p - 1) * (q - 1);
        BigInteger e = preferredE ?? ChooseExponent(phi);
        if (e <= 1 || e >= phi)
            throw new ArgumentOutOfRangeException(nameof(preferredE), "Require 1 < e < phi.");
        var (gcd, gcdSteps) = GcdWithSteps(e, phi);
        if (gcd != 1)
            throw new ArgumentException("e must be coprime to phi.", nameof(preferredE));

        var (d, inverseSteps) = ModInverseWithSteps(e, phi);
        var steps = new List<TraceStep>
        {
            new("Modulus", $"n = {p} × {q} = {n}"),
            new("Totient", $"φ(n) = ({p} - 1) × ({q} - 1) = {phi}"),
            new("Exponent", $"e = {e}")
        };
        steps.AddRange(gcdSteps);
        steps.AddRange(inverseSteps);
        return new(p, q, n, phi, e, d, steps);
    }

    private static BigInteger ChooseExponent(BigInteger phi)
    {
        foreach (int e in new[] { 65537, 257, 17, 5, 3 })
        {
            if (e < phi && GcdWithSteps(e, phi).Gcd == 1)
                return e;
        }
        for (BigInteger e = 7; e < phi; e += 2)
        {
            if (GcdWithSteps(e, phi).Gcd == 1)
                return e;
        }
        throw new ArgumentException("No valid exponent for this prime pair.");
    }

    public static RsaResult EncryptInteger(BigInteger message, BigInteger e, BigInteger n) =>
        TransformInteger(message, e, n);

    public static RsaResult DecryptInteger(BigInteger ciphertext, BigInteger d, BigInteger n) =>
        TransformInteger(ciphertext, d, n);

    private static RsaResult TransformInteger(BigInteger value, BigInteger exponent, BigInteger n)
    {
        ValidateKey(exponent, n);
        var (result, steps) = ModPowWithSteps(CheckBlock(value, n), exponent, n);
        return new(result.ToString(CultureInfo.InvariantCulture), steps);
    }

    private static void ValidateKey(BigInteger exponent, BigInteger n)
    {
        if (n <= 1)
            throw new ArgumentOutOfRangeException(nameof(n));
        if (exponent <= 0)
            throw new ArgumentOutOfRangeException(nameof(exponent));
    }

    private static BigInteger CheckBlock(BigInteger value, BigInteger n)
    {
        if (value < 0 || value >= n)
            throw new ArgumentOutOfRangeException(nameof(value), "Require 0 <= block < n.");
        return value;
    }

    private static int TextWidth(BigInteger exponent, BigInteger n)
    {
        ValidateKey(exponent, n);
        if (n <= 255)
            throw new ArgumentOutOfRangeException(nameof(n), "UTF-8 mode requires n > 255.");
        // Reserve the top bit so every possible byte sequence is below n.
        // The padding length itself must fit in one byte.
        return (int)Math.Min(255, (n.GetBitLength() - 1) / 8);
    }

    public static RsaResult EncryptText(string text, BigInteger e, BigInteger n)
    {
        int width = TextWidth(e, n);
        byte[] bytes = Utf8.GetBytes(text);
        if (width > 1)
            bytes = BlockModes.AddPadding(bytes, width);

        var blocks = new List<string>();
        var steps = new List<TraceStep>();
        for (int offset = 0; offset < bytes.Length; offset += width)
        {
            var message = new BigInteger(bytes.AsSpan(offset, width), isUnsigned: true, isBigEndian: true);
            steps.Add(new($"Block {blocks.Count + 1}", $"M = {message} ({width} bytes)"));
            BigInteger cipher = Power(message, e, n, steps);
            blocks.Add(cipher.ToString(CultureInfo.InvariantCulture));
        }
        return new(string.Join(' ', blocks), steps);
    }

    public static RsaResult DecryptText(string ciphertext, BigInteger d, BigInteger n)
    {
        int width = TextWidth(d, n);
        string[] blocks = ciphertext.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        byte[] bytes = new byte[checked(blocks.Length * width)];
        var steps = new List<TraceStep>();
        for (int i = 0; i < blocks.Length; i++)
        {
            if (!BigInteger.TryParse(blocks[i], NumberStyles.None, CultureInfo.InvariantCulture, out var c))
                throw new FormatException($"Invalid decimal block {i + 1}.");
            steps.Add(new($"Block {i + 1}", $"C = {c}"));
            BigInteger message = Power(CheckBlock(c, n), d, n, steps);
            byte[] block = message.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (block.Length > width)
                throw new ArgumentException("Decoded block exceeds the expected width.", nameof(ciphertext));
            // Right-align the integer to restore any leading zero bytes.
            block.CopyTo(bytes, (i + 1) * width - block.Length);
        }
        if (width > 1)
            bytes = BlockModes.RemovePadding(bytes, width);
        return new(Utf8.GetString(bytes), steps);
    }
}
