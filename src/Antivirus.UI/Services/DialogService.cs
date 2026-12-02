using System.Windows;
using Microsoft.Win32;

namespace Antivirus.UI.Services;

public interface IDialogService
{
    bool Confirm(string title, string message);
    string? PickFolder();
    string? PickSaveFile(string suggestedName, string filter);
}

public sealed class DialogService : IDialogService
{
    public bool Confirm(string title, string message)
        => MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

    public string? PickFolder()
    {
        var dialog = new OpenFolderDialog { Title = "Choisir un dossier" };
        return dialog.ShowDialog() == true ? dialog.FolderName : null;
    }

    public string? PickSaveFile(string suggestedName, string filter)
    {
        var dialog = new SaveFileDialog { FileName = suggestedName, Filter = filter };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }
}
