using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;

namespace Antivirus.UI.ViewModels;

/// <summary>Un message de la conversation avec l'assistant.</summary>
public sealed class ChatMessage
{
    public ChatMessage(bool isUser, string text)
    {
        IsUser = isUser;
        Text = text;
        Author = isUser ? "Toi" : VirusAssistant.Name;
        Time = DateTime.Now.ToString("HH:mm");
    }

    public bool IsUser { get; }
    public bool IsAssistant => !IsUser;
    public string Author { get; }
    public string Text { get; }
    public string Time { get; }
}

/// <summary>
/// Page « Assistant » : conversation avec Shieldy, qui explique simplement les virus et les résultats d'analyse.
/// </summary>
public partial class AssistantViewModel : ObservableObject
{
    private readonly IScanOrchestrator _orchestrator;
    private readonly IScanHistory _history;

    // Sujet de la dernière question : permet de comprendre « comment il fonctionne ? » juste après.
    private string? _currentTopic;

    public AssistantViewModel(IScanOrchestrator orchestrator, IScanHistory history)
    {
        _orchestrator = orchestrator;
        _history = history;
        Messages.Add(new ChatMessage(false, VirusAssistant.Welcome()));
        _ = RefreshAiStatusAsync();
    }

    /// <summary>État de l'IA générative locale, affiché en haut de la page.</summary>
    [ObservableProperty] private string _aiStatus = "IA générale (Ollama) : vérification…";

    private async Task RefreshAiStatusAsync()
    {
        AiStatus = await LocalLlm.IsAvailableAsync()
            ? $"🟢 IA générale active ({LocalLlm.Model}) : Shieldy peut aussi répondre aux questions de culture générale."
            : "⚪ IA générale non installée : Shieldy répond avec sa base de connaissances (installer Ollama pour la culture générale).";
    }

    public ObservableCollection<ChatMessage> Messages { get; } = new();

    public IReadOnlyList<string> Suggestions { get; } = new[]
    {
        "C'est quoi un virus ?",
        "C'est quoi un rançongiciel ?",
        "C'est quoi la quarantaine ?",
        "C'est quoi le phishing ?",
        "C'est quoi l'homme du milieu ?",
        "C'est quoi WannaCry ?",
        "Sujets",
        "Comment marche l'IA ?",
        "Comment me protéger ?",
        "Que faire si j'ai un virus ?"
    };

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SendCommand))]
    private string _input = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AnalyzeFileCommand), nameof(ExplainThreatsCommand))]
    private bool _isBusy;

    private bool CanSend() => !string.IsNullOrWhiteSpace(Input);
    private bool CanWork() => !IsBusy;

    [RelayCommand(CanExecute = nameof(CanSend))]
    private async Task SendAsync()
    {
        string question = Input.Trim();
        Input = "";
        await AskAsync(question);
    }

    [RelayCommand]
    private async Task AskSuggestionAsync(string? question)
    {
        if (!string.IsNullOrWhiteSpace(question)) await AskAsync(question);
    }

    private async Task AskAsync(string question)
    {
        Messages.Add(new ChatMessage(true, question));

        // 1) Conversation courante : saluer, au revoir, qui es-tu, heure, date, calcul, blague…
        if (AssistantSmallTalk.TryReply(VirusAssistant.ForMatching(question), out string chat))
        {
            Messages.Add(new ChatMessage(false, chat));
            return;
        }

        // 2) Base de connaissances (hors ligne, fiable, ne peut rien inventer).
        if (VirusAssistant.TryAnswer(question, ref _currentTopic, out string answer))
        {
            Messages.Add(new ChatMessage(false, answer));
            return;
        }

        // 3) Sujet inconnu : repli optionnel sur une IA générative locale (Ollama), si elle est installée.
        if (await LocalLlm.IsAvailableAsync())
        {
            var thinking = new ChatMessage(false, "Je ne connais pas ce sujet dans ma base, je demande à mon IA locale… 🤔");
            Messages.Add(thinking);

            string? generated = await LocalLlm.AskAsync(question);
            Messages.Remove(thinking);

            if (generated is not null)
            {
                Messages.Add(new ChatMessage(false,
                    generated + $"\n\n🤖 Réponse générée par l'IA locale ({LocalLlm.Model}) : elle peut contenir des erreurs, vérifie les informations importantes."));
                return;
            }
        }

        // 4) Sinon : réponse honnête, sans inventer.
        Messages.Add(new ChatMessage(false, AssistantSmallTalk.OutOfScope()));
    }

    [RelayCommand(CanExecute = nameof(CanWork))]
    private async Task AnalyzeFileAsync()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choisis le fichier que Shieldy doit examiner",
            Filter = "Tous les fichiers (*.*)|*.*",
            CheckFileExists = true
        };
        if (dialog.ShowDialog() != true) return;

        string path = dialog.FileName;
        Messages.Add(new ChatMessage(true, $"Peux-tu examiner « {Path.GetFileName(path)} » ?"));
        Messages.Add(new ChatMessage(false, "Je regarde… 🔍"));
        IsBusy = true;

        try
        {
            // Analyse complète : signatures + heuristique + IA, comme une vraie analyse.
            ScanResult result = await _orchestrator.ScanFileAsync(path);
            Messages.RemoveAt(Messages.Count - 1);
            Messages.Add(new ChatMessage(false, VirusAssistant.ExplainScan(result)));
        }
        catch (Exception ex)
        {
            Messages.RemoveAt(Messages.Count - 1);
            Messages.Add(new ChatMessage(false, "Je n'ai pas réussi à examiner ce fichier : " + ex.Message));
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanWork))]
    private async Task ExplainThreatsAsync()
    {
        Messages.Add(new ChatMessage(true, "Explique-moi les menaces que l'antivirus a trouvées."));
        IsBusy = true;

        try
        {
            var threats = (await _history.GetThreatsAsync())
                .OrderByDescending(t => t.Level)
                .ThenByDescending(t => t.DetectedAt)
                .Take(5)
                .ToList();

            if (threats.Count == 0)
            {
                Messages.Add(new ChatMessage(false,
                    "Bonne nouvelle : l'antivirus n'a trouvé aucune menace pour l'instant. 🎉\n" +
                    "Lance une analyse (rapide ou complète) si tu veux vérifier ton ordinateur."));
                return;
            }

            Messages.Add(new ChatMessage(false,
                $"L'antivirus a trouvé {threats.Count} élément(s) à surveiller. Je commence par les plus graves :"));
            foreach (var t in threats)
            {
                Messages.Add(new ChatMessage(false, VirusAssistant.ExplainThreat(t)));
            }
        }
        catch (Exception ex)
        {
            Messages.Add(new ChatMessage(false, "Je n'ai pas pu lire la liste des menaces : " + ex.Message));
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void Clear()
    {
        Messages.Clear();
        _currentTopic = null;
        _ = RefreshAiStatusAsync();
        Messages.Add(new ChatMessage(false, VirusAssistant.Welcome()));
    }
}
