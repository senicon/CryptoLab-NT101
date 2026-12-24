using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class BlockEditor : UserControl
{
    internal delegate (byte[] Output, byte[]? IV, IReadOnlyList<TraceStep> Steps) BlockTransform(
        bool decrypt, byte[] input, byte[] key, CipherBlockMode mode, PaddingScheme padding, byte[]? iv);

    private static readonly UTF8Encoding Utf8 = new(false, true);
    private int blockSize;
    private byte[]? result;
    private bool IsAes => blockSize == 16;
    private int KeyBytes => IsAes ? 16 + KeySize.SelectedIndex * 8 : 8;
    private CipherBlockMode SelectedMode => (CipherBlockMode)Mode.SelectedItem;

    public BlockEditor() => InitializeComponent();

    internal void Configure(int blockSize, string exampleLabel, string exampleKey,
        string exampleInput, BlockTransform transform)
    {
        this.blockSize = blockSize;
        SizeGroup.Visibility = IsAes ? Visibility.Visible : Visibility.Collapsed;
        Mode.ItemsSource = IsAes ? Enum.GetValues<CipherBlockMode>() : new[] { CipherBlockMode.ECB, CipherBlockMode.CBC };
        PaddingChoice.ItemsSource = Enum.GetValues<PaddingScheme>();
        KeyFormat.ItemsSource = IsAes ? new[] { "Hex", "Văn bản UTF-8" } : new[] { "Hex (16 ký tự)", "Văn bản (8 byte)" };
        Mode.SelectedIndex = KeyFormat.SelectedIndex = PaddingChoice.SelectedIndex = 0;
        Panel.TraceTitle.Text = IsAes ? "Khóa vòng và trạng thái khối 1" : "Lịch khóa và 16 vòng Feistel của khối 1";
        Example.Content = exampleLabel;
        Example.Click += (_, _) => Panel.Run(() =>
        {
            Mode.SelectedItem = CipherBlockMode.ECB;
            PaddingChoice.SelectedItem = PaddingScheme.None;
            KeySize.SelectedIndex = KeyFormat.SelectedIndex = OutputFormat.SelectedIndex = 0;
            InputFormat.SelectedIndex = 1;
            KeyText.Text = exampleKey;
            IvText.Clear();
            result = null;
            Panel.Reset(exampleInput);
        });
        Mode.SelectionChanged += (_, _) =>
        {
            PaddingChoice.SelectedItem = SelectedMode == CipherBlockMode.CTR ? PaddingScheme.None : PaddingScheme.PKCS7;
            UpdateLabels();
        };
        KeyFormat.SelectionChanged += (_, _) => UpdateLabels();
        KeySize.SelectionChanged += (_, _) => UpdateLabels();
        OutputFormat.SelectionChanged += (_, _) => Panel.Run(FormatResult);
        Panel.Swapped += () => InputFormat.SelectedIndex = OutputFormat.SelectedIndex + 1;
        Panel.Cleared += () =>
        {
            result = null;
            KeyText.Clear();
            IvText.Clear();
        };
        Panel.Transform += decrypt => Execute(decrypt, transform);
        UpdateLabels();
    }

    private void UpdateLabels()
    {
        KeyLabel.Text = KeyFormat.SelectedIndex == 0
            ? $"Khóa ({KeyBytes * 2} ký tự Hex)" : $"Khóa ({KeyBytes} byte UTF-8)";
        string label = IsAes ? "IV/Nonce" : "IV";
        bool useIv = SelectedMode != CipherBlockMode.ECB;
        IvText.IsEnabled = GenerateIv.IsEnabled = useIv;
        IvLabel.Text = useIv
            ? $"{label} ({blockSize * 2} ký tự Hex) • Để trống khi mã hóa để tự sinh"
            : $"{label} • Không dùng trong chế độ ECB";
    }

    private void NewIv(object sender, RoutedEventArgs e) => Panel.Run(() =>
        IvText.Text = Convert.ToHexString(RandomNumberGenerator.GetBytes(blockSize)));

    private static byte[] Hex(string text, string field)
    {
        try { return Convert.FromHexString(string.Concat(text.Where(c => !char.IsWhiteSpace(c)))); }
        catch (FormatException)
        {
            throw new InvalidDataException($"{field} phải gồm các cặp ký tự Hex (0–9, A–F).");
        }
    }

    private byte[] ReadInput()
    {
        string text = Panel.Input.Text;
        try
        {
            return InputFormat.SelectedIndex switch
            {
                0 => Utf8.GetBytes(text),
                1 => Hex(text, "Dữ liệu vào"),
                _ => Convert.FromBase64String(text)
            };
        }
        catch (FormatException)
        {
            throw new InvalidDataException("Dữ liệu vào không đúng định dạng Base64.");
        }
    }

    private byte[]? ReadIv(bool decrypt)
    {
        if (SelectedMode == CipherBlockMode.ECB) return null;
        if (!decrypt && string.IsNullOrWhiteSpace(IvText.Text)) return null;
        byte[] iv = Hex(IvText.Text, "IV");
        if (iv.Length != blockSize)
            throw new InvalidDataException($"IV cần đúng {blockSize * 2} ký tự Hex. Khi giải mã, hãy dùng IV lúc mã hóa.");
        return iv;
    }

    private void Execute(bool decrypt, BlockTransform transform)
    {
        result = null;
        Panel.ShowResult("", []);
        byte[] key = KeyFormat.SelectedIndex == 0 ? Hex(KeyText.Text, "Khóa") : Utf8.GetBytes(KeyText.Text);
        if (key.Length != KeyBytes)
            throw new InvalidDataException($"Độ dài khóa cần đúng {KeyBytes} byte. Khóa đã nhập có {key.Length} byte.");

        var input = ReadInput();
        if (input.Length == 0)
            throw new InvalidDataException("Hãy nhập dữ liệu cần xử lý.");
        var padding = (PaddingScheme)PaddingChoice.SelectedItem;
        bool partialAllowed = SelectedMode == CipherBlockMode.CTR && padding == PaddingScheme.None;
        if (!partialAllowed && (decrypt || padding == PaddingScheme.None) && input.Length % blockSize != 0)
            throw new InvalidDataException($"Độ dài dữ liệu phải là bội số của {blockSize} byte. Hãy kiểm tra định dạng và kiểu đệm.");

        var response = transform(decrypt, input, key, SelectedMode, padding, ReadIv(decrypt));
        if (response.IV != null)
            IvText.Text = Convert.ToHexString(response.IV);
        result = response.Output;
        Panel.ShowResult(EncodedOutput(), response.Steps);
    }

    private void FormatResult()
    {
        if (result != null)
            Panel.Output.Text = EncodedOutput();
    }

    private string EncodedOutput() => OutputFormat.SelectedIndex == 0
        ? Convert.ToHexString(result!) : Convert.ToBase64String(result!);
}
