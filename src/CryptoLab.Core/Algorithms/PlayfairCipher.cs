using System.Text;
using CryptoLab.Core.Models;

namespace CryptoLab.Core.Algorithms;

public static class PlayfairCipher
{
    public static PlayfairResult Encrypt(string plaintext, string key,
        PlayfairMode mode = PlayfairMode.Matrix5x5) =>
        Transform(plaintext, key, mode, decrypt: false);

    /// <summary>Keep fillers because genuine X and Q cannot be distinguished from inserted ones.</summary>
    public static PlayfairResult Decrypt(string ciphertext, string key,
        PlayfairMode mode = PlayfairMode.Matrix5x5) =>
        Transform(ciphertext, key, mode, decrypt: true);

    private static PlayfairResult Transform(string text, string key, PlayfairMode mode, bool decrypt)
    {
        string alphabet = mode switch
        {
            PlayfairMode.Matrix5x5 => "ABCDEFGHIKLMNOPQRSTUVWXYZ",
            PlayfairMode.Matrix6x6 => "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
        int size = mode == PlayfairMode.Matrix5x5 ? 5 : 6;
        var matrix = new char[size, size];
        var positions = new Dictionary<char, (int Row, int Col)>();
        foreach (char symbol in (Normalize(key, alphabet) + alphabet).Distinct())
        {
            int row = positions.Count / size;
            int col = positions.Count % size;
            matrix[row, col] = symbol;
            positions.Add(symbol, (row, col));
        }

        var pairs = SplitPairs(Normalize(text, alphabet), decrypt);
        var steps = new List<TraceStep>();
        var output = new StringBuilder();
        int shift = decrypt ? size - 1 : 1;
        foreach (string pair in pairs)
        {
            var (r1, c1) = positions[pair[0]];
            var (r2, c2) = positions[pair[1]];
            string from = $"{Describe(r1, c1)} {Describe(r2, c2)}";
            string rule;
            if (r1 == r2)
            {
                rule = decrypt ? "Cùng hàng, dịch trái" : "Cùng hàng, dịch phải";
                c1 = (c1 + shift) % size;
                c2 = (c2 + shift) % size;
            }
            else if (c1 == c2)
            {
                rule = decrypt ? "Cùng cột, dịch lên" : "Cùng cột, dịch xuống";
                r1 = (r1 + shift) % size;
                r2 = (r2 + shift) % size;
            }
            else
            {
                rule = "Hình chữ nhật, đổi cột";
                (c1, c2) = (c2, c1);
            }

            output.Append(matrix[r1, c1]).Append(matrix[r2, c2]);
            steps.Add(new($"Cặp {steps.Count + 1} ({pair})",
                $"{rule}: {from} → {Describe(r1, c1)} {Describe(r2, c2)}"));
        }
        return new(matrix, pairs, output.ToString(), steps);

        string Describe(int row, int col) => $"{matrix[row, col]} ({row + 1}, {col + 1})";
    }

    private static string Normalize(string text, string alphabet)
    {
        ArgumentNullException.ThrowIfNull(text);
        string upper = text.ToUpperInvariant();
        if (!alphabet.Contains('J'))
            upper = upper.Replace('J', 'I');
        return new string(upper.Where(alphabet.Contains).ToArray());
    }

    private static List<string> SplitPairs(string text, bool decrypt)
    {
        if (decrypt && text.Length % 2 != 0)
            throw new ArgumentException("Ciphertext must contain complete pairs.", nameof(text));

        var pairs = new List<string>();
        int index = 0;
        while (index < text.Length)
        {
            char first = text[index++];
            bool insert = !decrypt && (index == text.Length || text[index] == first);
            char filler = first == 'X' ? 'Q' : 'X';
            char second = insert ? filler : text[index++];
            pairs.Add($"{first}{second}");
        }
        return pairs;
    }
}
