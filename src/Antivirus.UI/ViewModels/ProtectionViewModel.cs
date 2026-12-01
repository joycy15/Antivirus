using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

public partial class ProtectionViewModel : ObservableObject, IDisposable
{
    private readonly IFileMonitor _monitor;
    private readonly IDialogService _dialogs;

    public ProtectionViewModel(IFileMonitor monitor, IDialogService dialogs)
    {
        _monitor = monitor;
        _dialogs = dialogs;
        _monitor.StateChanged += OnStateChanged;
        Refresh();
    }

    public ObservableCollection<string> Folders { get; } = new();

    [ObservableProperty] private bool _isRunning;
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty] private string _toggleText = "";

    [RelayCommand]
    private void Toggle()
    {
        if (_monitor.IsRunning) _monitor.Stop(); else _monitor.Start();
        Refresh();
    }

    [RelayCommand]
    private void AddFolder()
    {
        var folder = _dialogs.PickFolder();
        if (folder is not null) _monitor.AddFolder(folder);
        Refresh();
    }

    [RelayCommand]
    private void RemoveFolder(string? folder)
    {
        if (folder is null) return;
        _monitor.RemoveFolder(folder);
        Refresh();
    }

    private void Refresh()
    {
        IsRunning = _monitor.IsRunning;
        StatusText = IsRunning ? "La protection en temps réel est active." : "La protection en temps réel est désactivée.";
        ToggleText = IsRunning ? "Désactiver" : "Activer";
        Folders.Clear();
        foreach (var f in _monitor.WatchedFolders) Folders.Add(f);
    }

    private void OnStateChanged(object? sender, EventArgs e) => UiThread.Run(Refresh);
    public void Dispose() => _monitor.StateChanged -= OnStateChanged;
}
