using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using CryptoLab.Core.Algorithms;
using CryptoLab.Core.Models;

namespace CryptoLab.Wpf.Views;

public partial class PlayfairView : UserControl
{
    private PlayfairMode SelectedMode => Mode.SelectedIndex == 1 ? PlayfairMode.Matrix6x6 : PlayfairMode.Matrix5x5;

    public PlayfairView()
    {
        InitializeComponent();
        Panel.Transform += Transform;
        Panel.Cleared += () => Keyword.Clear();
        Panel.Input.TextChanged += (_, _) => Pairs.Clear();
        Mode.SelectionChanged += (_, _) => PreviewMatrix();
        Keyword.TextChanged += (_, _) => PreviewMatrix();
        PreviewMatrix();
    }

    private void LoadExample(object sender, RoutedEventArgs e) => Panel.Run(() =>
    {
        Mode.SelectedIndex = 0;
        Keyword.Text = "MONARCHY";
        Panel.Reset("INSTRUMENTS");
        Pairs.Clear();
    });

    private void PreviewMatrix() => Panel.Run(() =>
    {
        Pairs.Clear();
        Panel.ShowResult("", []);
        DrawMatrix(PlayfairCipher.Encrypt("", Keyword.Text, SelectedMode).KeyMatrix);
    });

    private void DrawMatrix(char[,] matrix)
    {
        Matrix.Children.Clear();
        Matrix.Rows = Matrix.Columns = matrix.GetLength(0);
        var fill = (Brush)FindResource("Inset");
        var edge = (Brush)FindResource("InputBorder");
        var ink = (Brush)FindResource("AmberText");
        var font = (FontFamily)FindResource("Mono");
        foreach (char symbol in matrix)
        {
            Matrix.Children.Add(new Border
            {
                Margin = new Thickness(1),
                CornerRadius = new CornerRadius(3),
                BorderBrush = edge,
                BorderThickness = new Thickness(1),
                Background = fill,
                Child = new TextBlock
                {
                    Text = symbol.ToString(),
                    FontFamily = font,
                    FontSize = 14,
                    FontWeight = FontWeights.Bold,
                    Foreground = ink,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            });
        }
    }

    private void Transform(bool decrypt)
    {
        Panel.ShowResult("", []);
        string key = Keyword.Text;
        if (!key.Any(c => char.IsAsciiLetter(c) || (SelectedMode == PlayfairMode.Matrix6x6 && char.IsAsciiDigit(c))))
            throw new InvalidDataException("Từ khóa cần có ít nhất một ký tự thuộc ma trận đã chọn.");

        string text = Panel.Input.Text;
        var result = decrypt ? PlayfairCipher.Decrypt(text, key, SelectedMode)
                             : PlayfairCipher.Encrypt(text, key, SelectedMode);
        if (result.Digrams.Count == 0)
            throw new InvalidDataException("Hãy nhập dữ liệu có ký tự thuộc ma trận đã chọn.");

        Pairs.Text = string.Join("  ", result.Digrams);
        Panel.ShowResult(result.Output, result.Steps);
    }
}
