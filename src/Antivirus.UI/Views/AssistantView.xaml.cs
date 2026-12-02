using System.Windows.Controls;

namespace Antivirus.UI.Views;

public partial class AssistantView : UserControl
{
    public AssistantView()
    {
        InitializeComponent();
    }

    /// <summary>Fait défiler la conversation jusqu'au dernier message quand un nouveau message arrive.</summary>
    private void ChatScroll_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (e.ExtentHeightChange > 0)
        {
            ChatScroll.ScrollToEnd();
        }
    }
}
