using System.Globalization;
using System.Numerics;
using System.Windows;
using System.Windows.Controls;
using CryptoLab.Core.Algorithms;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class RsaView : UserControl
{
    private RsaKeyPair? keys;
    private static readonly int[] Lengths = [16, 32, 64, 128, 256, 512];

    public RsaView()
    {
        InitializeComponent();
        Bits.ItemsSource = Lengths.Select(bits => $"{bits} bit");
        Bits.SelectedIndex = 2;
        Panel.Transform += Transform;
        Panel.Cleared += () =>
        {
            P.Clear();
            Q.Clear();
            E.Clear();
            ForgetKey();
        };
        foreach (TextBox field in new[] { P, Q, E })
            field.TextChanged += (_, _) => ForgetKey();
        Mode.SelectionChanged += (_, _) =>
        {
            Panel.ShowResult("", keys?.Steps ?? []);
            Panel.DismissError();
            ShowGuidance();
        };
        ShowGuidance();
    }

    private void ShowGuidance() => Guidance.Text = Mode.SelectedIndex == 0
        ? "Nhập một số nguyên từ 0 đến n − 1."
        : "Cần n > 255. Bản mã gồm các số cách nhau bằng dấu cách.";

    private void ForgetKey()
    {
        keys = null;
        Modulus.Clear();
        Totient.Clear();
        PublicExponent.Clear();
        PrivateExponent.Clear();
        Panel.ShowResult("", []);
        Panel.DismissError();
    }

    private void DisplayKey(RsaKeyPair pair)
    {
        P.Text = pair.P.ToString();
        Q.Text = pair.Q.ToString();
        E.Text = pair.E.ToString();
        keys = pair;
        Modulus.Text = pair.N.ToString();
        Totient.Text = pair.Phi.ToString();
        PublicExponent.Text = pair.E.ToString();
        PrivateExponent.Text = pair.D.ToString();
        Panel.ShowResult("", pair.Steps);
    }

    private void ExampleOne(object sender, RoutedEventArgs e) => Example(11, 17, 7, "88");
    private void ExampleTwo(object sender, RoutedEventArgs e) => Example(61, 53, 17, "65");

    private void Example(int p, int q, int exponent, string message) => Panel.Run(() =>
    {
        Mode.SelectedIndex = 0;
        Panel.Reset(message);
        DisplayKey(RsaCipher.CreateKeyPair(p, q, exponent));
    });

    private static BigInteger Number(string value, string field) =>
        BigInteger.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number)
            ? number : throw new InvalidDataException($"{field} phải là số nguyên thập phân.");

    private async Task RunAsync(Func<Task> operation)
    {
        Panel.DismissError();
        IsEnabled = false;
        Guidance.Text = "Đang tính toán…";
        try { await operation(); }
        catch (Exception error) { Panel.ShowError(error); }
        finally
        {
            IsEnabled = true;
            ShowGuidance();
        }
    }

    private async void Calculate(object sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        var p = Number(P.Text, "p");
        var q = Number(Q.Text, "q");
        var exponent = Number(E.Text, "e");
        DisplayKey(await Task.Run(() => RsaCipher.CreateKeyPair(p, q, exponent)));
    });

    private async void Generate(object sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        int bits = Lengths[Bits.SelectedIndex];
        DisplayKey(await Task.Run(() => RsaCipher.GenerateKeyPair(bits)));
    });

    private async void Transform(bool decrypt) => await RunAsync(async () =>
    {
        var pair = keys ?? throw new InvalidDataException("Hãy tính hoặc sinh khóa RSA trước khi thực hiện.");
        Panel.ShowResult("", pair.Steps);
        string input = Panel.Input.Text;
        bool useText = Mode.SelectedIndex == 1;
        if (input.Length == 0 || (decrypt && string.IsNullOrWhiteSpace(input)))
            throw new InvalidDataException("Hãy nhập dữ liệu cần xử lý.");

        var result = await Task.Run(() =>
        {
            if (useText)
                return decrypt ? RsaCipher.DecryptText(input, pair.D, pair.N)
                               : RsaCipher.EncryptText(input, pair.E, pair.N);
            var value = Number(input, "Dữ liệu vào");
            return decrypt ? RsaCipher.DecryptInteger(value, pair.D, pair.N)
                           : RsaCipher.EncryptInteger(value, pair.E, pair.N);
        });
        Panel.ShowResult(result.Output, [.. pair.Steps, .. result.Steps]);
    });
}
