using System.Windows.Controls;
using CryptoLab.Core.Algorithms;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class DesView : UserControl
{
    public DesView()
    {
        InitializeComponent();
        Editor.Configure(
            blockSize: 8,
            exampleLabel: "Nạp ví dụ chuẩn NIST",
            exampleKey: "133457799BBCDFF1",
            exampleInput: "0123456789ABCDEF",
            transform: Transform);
    }

    private static (byte[], byte[]?, IReadOnlyList<TraceStep>) Transform(
        bool decrypt, byte[] input, byte[] key, CipherBlockMode mode, PaddingScheme padding, byte[]? iv)
    {
        var result = decrypt ? DesCipher.Decrypt(input, key, mode, padding, iv)
                             : DesCipher.Encrypt(input, key, mode, padding, iv);
        return (result.Output, result.IV, result.Steps);
    }
}
