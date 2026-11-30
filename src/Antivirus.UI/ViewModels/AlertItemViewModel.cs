using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

/// <summary>Une alerte (carte) utilisée par le tableau de bord et la page Menaces détectées.</summary>
public partial class AlertItemViewModel : ObservableObject
{
    private readonly IQuarantineManager _quarantine;

    public AlertItemViewModel(ThreatAlert alert, IQuarantineManager quarantine)
    {
        Alert = alert;
        _quarantine = quarantine;
        _isQuarantined = alert.IsQuarantined;
    }

    public ThreatAlert Alert { get; }
    public string FileName => Path.GetFileName(Alert.FilePath);
    public string Folder => Path.GetDirectoryName(Alert.FilePath) ?? "";
    public string Detail => Alert.Detail;
    public string TimeAgo => Formatters.TimeAgo(Alert.DetectedAt);

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuarantineCommand))]
    private bool _isQuarantined;

    [ObservableProperty]
    private string? _error;

    [RelayCommand(CanExecute = nameof(CanQuarantine))]
    private async Task QuarantineAsync()
    {
        try
        {
            Error = null;
            await _quarantine.QuarantineAsync(Alert.FilePath, Alert.Level);
            IsQuarantined = true;
        }
        catch (Exception ex)
        {
            Error = "Échec de la mise en quarantaine : " + ex.Message;
        }
    }

    private bool CanQuarantine() => !IsQuarantined;
}
