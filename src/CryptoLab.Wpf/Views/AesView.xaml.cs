using System.Windows.Controls;
using CryptoLab.Core.Algorithms;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class AesView : UserControl
{
    public AesView()
    {
        InitializeComponent();
        Editor.Configure(
            blockSize: 16,
            exampleLabel: "Nạp ví dụ chuẩn NIST FIPS 197",
            exampleKey: "000102030405060708090A0B0C0D0E0F",
            exampleInput: "00112233445566778899AABBCCDDEEFF",
            transform: Transform);
    }

    private static (byte[], byte[]?, IReadOnlyList<TraceStep>) Transform(
        bool decrypt, byte[] input, byte[] key, CipherBlockMode mode, PaddingScheme padding, byte[]? iv)
    {
        var result = decrypt ? AesCipher.Decrypt(input, key, mode, padding, iv)
                             : AesCipher.Encrypt(input, key, mode, padding, iv);
        return (result.Output, result.IV, result.Steps);
    }
}
