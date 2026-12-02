using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;

namespace Antivirus.UI.Services;

/// <summary>
/// Repli OPTIONNEL de l'assistant sur une IA générative qui tourne sur l'ordinateur (Ollama, https://ollama.com).
/// Utilisé seulement quand la question ne correspond à aucun sujet de la base de connaissances.
///
/// - Rien n'est envoyé sur Internet : Ollama écoute sur http://localhost:11434.
/// - Si Ollama n'est pas installé ou pas lancé, l'assistant fonctionne normalement sans lui.
/// - Réglages : ANTIVIRUS_OLLAMA_URL (défaut http://localhost:11434), ANTIVIRUS_ASSISTANT_MODEL (défaut llama3.2).
///   Installation : installer Ollama, puis « ollama pull llama3.2 ».
/// </summary>
public static class LocalLlm
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(90) };

    private static readonly string BaseUrl =
        (Environment.GetEnvironmentVariable("ANTIVIRUS_OLLAMA_URL") ?? "http://localhost:11434").TrimEnd('/');

    public static readonly string Model =
        Environment.GetEnvironmentVariable("ANTIVIRUS_ASSISTANT_MODEL") ?? "llama3.2";

    private const string SystemPrompt =
        "Tu es Shieldy, l'assistant de l'antivirus AIShield, créé par une équipe de 5 étudiants. Tu réponds toujours en français, " +
        "avec des mots simples, comme si tu parlais à quelqu'un qui ne connaît rien à l'informatique (un enfant de 12 ans doit comprendre). " +
        "Ta spécialité est la cybersécurité (virus, arnaques, mots de passe, vie privée), mais tu peux aussi répondre brièvement " +
        "aux questions de culture générale et de la vie courante (sciences, histoire, géographie, langue, conseils simples). " +
        "Utilise si possible une comparaison de la vie courante. Réponds en 150 mots maximum. " +
        "Tu ne donnes jamais d'instructions pour créer un virus, pirater un compte ou un système, ou contourner une protection : " +
        "dans ce cas, explique le danger et comment se protéger. Tu ne donnes pas de conseils médicaux, juridiques ou financiers précis : " +
        "tu orientes vers un professionnel. Si tu n'es pas sûr d'une information, dis-le clairement au lieu d'inventer. " +
        "Pour une situation grave (chantage, harcèlement, détresse, danger), conseille de demander de l'aide à un adulte de confiance ou aux autorités.";

    private static bool? _available;
    private static DateTime _checkedAt = DateTime.MinValue;

    /// <summary>Vérifie (au plus une fois par minute) si Ollama répond sur cet ordinateur.</summary>
    public static async Task<bool> IsAvailableAsync()
    {
        if (_available is not null && DateTime.UtcNow - _checkedAt < TimeSpan.FromMinutes(1))
            return _available.Value;

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));
            using var response = await Http.GetAsync($"{BaseUrl}/api/tags", cts.Token);
            _available = response.IsSuccessStatusCode;
        }
        catch
        {
            _available = false;
        }

        _checkedAt = DateTime.UtcNow;
        return _available.Value;
    }

    /// <summary>Pose la question au modèle local. Renvoie null en cas d'échec (l'assistant garde alors sa réponse normale).</summary>
    public static async Task<string?> AskAsync(string question, CancellationToken ct = default)
    {
        try
        {
            var request = new
            {
                model = Model,
                stream = false,
                messages = new object[]
                {
                    new { role = "system", content = SystemPrompt },
                    new { role = "user", content = question }
                },
                options = new { temperature = 0.3 }
            };

            using var response = await Http.PostAsJsonAsync($"{BaseUrl}/api/chat", request, ct);
            if (!response.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            string? content = doc.RootElement.GetProperty("message").GetProperty("content").GetString();
            return string.IsNullOrWhiteSpace(content) ? null : content.Trim();
        }
        catch
        {
            return null;
        }
    }
}
