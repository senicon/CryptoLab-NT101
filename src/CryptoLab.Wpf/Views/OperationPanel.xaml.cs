using System.Text;
using System.Windows;
using System.Windows.Controls;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class OperationPanel : UserControl
{
    internal event Action<bool>? Transform;
    internal event Action? Swapped;
    internal event Action? Cleared;

    public OperationPanel() => InitializeComponent();

    internal void Reset(string input = "")
    {
        Input.Text = input;
        ShowResult("", []);
        DismissError();
    }

    internal void ShowResult(string output, IReadOnlyList<TraceStep> steps)
    {
        Output.Text = output;
        Status.Text = output.Length > 0 ? "Hoàn tất" : "";
        Trace.ItemsSource = steps;
        if (Trace.Template?.FindName("PART_ScrollViewer", Trace) is ScrollViewer scroll)
            scroll.ScrollToTop();
    }

    internal void Run(Action action)
    {
        DismissError();
        try { action(); }
        catch (Exception error) { ShowError(error); }
    }

    internal void DismissError()
    {
        Banner.Visibility = Visibility.Collapsed;
        Status.Text = "";
    }

    internal void ShowError(Exception error)
    {
        ErrorText.Text = error switch
        {
            InvalidDataException => error.Message,
            DecoderFallbackException => "Không giải mã được văn bản UTF-8. Hãy kiểm tra khóa và bản mã.",
            EncoderFallbackException => "Văn bản chứa ký tự Unicode không hợp lệ.",
            FormatException => "Bản mã RSA phải gồm các số nguyên thập phân cách nhau bằng khoảng trắng.",
            ArgumentException a => a.ParamName switch
            {
                "text" => "Bản mã PlayFair cần đủ cặp. Hãy nhập số ký tự hợp lệ chẵn.",
                "p" => "p phải là số nguyên tố.",
                "q" => "q phải là số nguyên tố khác p.",
                "preferredE" => "Cần chọn e lớn hơn 1, nhỏ hơn φ(n) và nguyên tố cùng nhau với φ(n).",
                "n" => "Chế độ văn bản UTF-8 yêu cầu n lớn hơn 255. Hãy chọn khóa lớn hơn.",
                "value" => "Mỗi giá trị RSA phải thỏa mãn 0 ≤ giá trị < n.",
                "ciphertext" => "Khối RSA sau giải mã quá dài. Hãy kiểm tra bản mã và khóa.",
                "input" => "Dữ liệu đệm không hợp lệ. Hãy kiểm tra khóa, IV, bản mã và kiểu đệm.",
                _ => "Tham số không hợp lệ. Hãy kiểm tra dữ liệu và chọn lại khóa."
            },
            _ => "Không thể hoàn thành thao tác. Hãy kiểm tra dữ liệu và thử lại."
        };
        Banner.Visibility = Visibility.Visible;
    }

    private void Encrypt(object sender, RoutedEventArgs e) => Run(() => Transform?.Invoke(false));
    private void Decrypt(object sender, RoutedEventArgs e) => Run(() => Transform?.Invoke(true));

    private void Clear(object sender, RoutedEventArgs e) => Run(() =>
    {
        Reset();
        Cleared?.Invoke();
    });

    private string RequireOutput() => Output.Text.Length > 0
        ? Output.Text : throw new InvalidDataException("Chưa có kết quả. Hãy mã hóa hoặc giải mã trước.");

    private void Swap(object sender, RoutedEventArgs e) => Run(() =>
    {
        Input.Text = RequireOutput();
        Swapped?.Invoke();
        Input.Focus();
        Input.SelectAll();
    });

    private void Copy(object sender, RoutedEventArgs e) => Run(() =>
    {
        string text = RequireOutput();
        try
        {
            Clipboard.SetText(text);
            Status.Text = "Đã sao chép";
        }
        catch (Exception)
        {
            throw new InvalidDataException("Không thể sao chép vào bộ nhớ tạm. Hãy thử lại.");
        }
    });
}
