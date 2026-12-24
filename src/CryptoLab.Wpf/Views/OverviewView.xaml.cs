using System.Windows;
using System.Windows.Controls;

namespace CryptoLab.Wpf.Views;

public partial class OverviewView : UserControl
{
    private record Algorithm(int Index, string Name,
        string Feature, string Kind, string Key, string Block, string Usage);

    public event Action<int>? AlgorithmSelected;

    public OverviewView()
    {
        InitializeComponent();
        DataContext = new Algorithm[]
        {
            new(1, "PlayFair", "Ma trận 5×5 hoặc 6×6",
                "Thay thế theo cặp", "Từ khóa tùy độ dài", "2 ký tự", "Mật mã cổ điển"),
            new(2, "RSA", "Khóa công khai và riêng",
                "Bất đối xứng", "16–512 bit (tự sinh)", "0 ≤ M < n", "Trao đổi khóa, chữ ký số"),
            new(3, "DES", "16 vòng Feistel",
                "Khối đối xứng", "56 bit + 8 bit chẵn lẻ", "64 bit", "Nghiên cứu hệ thống cũ"),
            new(4, "AES", "10, 12 hoặc 14 vòng",
                "Khối đối xứng", "128, 192, 256 bit", "128 bit", "Bảo vệ tệp và kết nối")
        };
    }

    private void OpenAlgorithm(object sender, RoutedEventArgs e) =>
        AlgorithmSelected?.Invoke(((Algorithm)((Button)sender).DataContext).Index);
}
