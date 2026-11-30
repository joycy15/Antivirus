namespace Antivirus.UI.Services;

public interface INavigationService
{
    event Action<string, bool>? NavigationRequested;
    void Navigate(string key, bool autoStart = false);
}

public sealed class NavigationService : INavigationService
{
    public event Action<string, bool>? NavigationRequested;
    public void Navigate(string key, bool autoStart = false) => NavigationRequested?.Invoke(key, autoStart);
}
