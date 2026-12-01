using System.Windows;
using Antivirus.UI.ViewModels;

namespace Antivirus.UI;

public partial class MainWindow : Window
{
    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = viewModel;
        FitToWorkArea();
    }

    /// <summary>
    /// Adapte la fenêtre à la zone utile de l'écran (écran sans la barre des tâches) et la centre.
    /// Sans cela, sur un écran petit ou très zoomé, la fenêtre de 1320 x 860 dépasse de l'écran
    /// (le haut et le bas sont coupés) et n'apparaît pas centrée.
    /// </summary>
    private void FitToWorkArea()
    {
        Rect area = SystemParameters.WorkArea;

        MinWidth = Math.Min(MinWidth, area.Width);
        MinHeight = Math.Min(MinHeight, area.Height);
        Width = Math.Min(Width, area.Width);
        Height = Math.Min(Height, area.Height);

        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = area.Left + (area.Width - Width) / 2;
        Top = area.Top + (area.Height - Height) / 2;
    }
}
