using System.Windows;
using System.Windows.Controls;
using CryptoLab.Wpf.Views;

namespace CryptoLab.Wpf;

public partial class MainWindow : Window
{
    private readonly RadioButton[] buttons;
    private readonly UserControl[] views;

    public MainWindow()
    {
        InitializeComponent();
        buttons = Navigation.Children.OfType<RadioButton>().ToArray();
        var overview = new OverviewView();
        views = [overview, new PlayfairView(), new RsaView(), new DesView(), new AesView()];
        overview.AlgorithmSelected += index => buttons[index].IsChecked = true;
        buttons[0].IsChecked = true;
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        if (e.Source is not RadioButton selected) return;
        int index = Array.IndexOf(buttons, selected);
        ActiveModule.Text = $"Chức năng: {selected.Content}";
        Workspace.Content = views[index];
    }
}
