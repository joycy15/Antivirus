using System.Collections;
using System.Windows;
using System.Windows.Controls;

namespace Antivirus.UI.Views;

public partial class HistoryTable : UserControl
{
    public static readonly DependencyProperty ItemsSourceProperty =
        DependencyProperty.Register(nameof(ItemsSource), typeof(IEnumerable), typeof(HistoryTable), new PropertyMetadata(null));

    public IEnumerable? ItemsSource
    {
        get => (IEnumerable?)GetValue(ItemsSourceProperty);
        set => SetValue(ItemsSourceProperty, value);
    }

    public HistoryTable() => InitializeComponent();
}
