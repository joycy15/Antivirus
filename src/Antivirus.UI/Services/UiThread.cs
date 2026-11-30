using System.Windows;

namespace Antivirus.UI.Services;

public static class UiThread
{
    /// <summary>Exécute l'action sur le thread de l'interface (les événements des services arrivent sur d'autres threads).</summary>
    public static void Run(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.BeginInvoke(action);
    }
}
