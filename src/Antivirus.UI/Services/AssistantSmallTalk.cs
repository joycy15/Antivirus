using System.Data;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Antivirus.UI.Services;

/// <summary>
/// Les bases d'une conversation pour Shieldy, sans Internet : saluer, dire au revoir, se présenter,
/// donner l'heure et la date, faire un calcul simple, raconter une blague, réagir aux émotions,
/// et répondre poliment aux questions de culture générale qu'il ne peut pas traiter seul.
/// </summary>
public static class AssistantSmallTalk
{
    private static readonly Random Rng = new();
    private static readonly CultureInfo Fr = new("fr-FR");

    private sealed record Rule(string[] Patterns, int MaxWords, Func<string, string> Reply);

    private static string Pick(params string[] options) => options[Rng.Next(options.Length)];

    private static readonly Rule[] Rules =
    {
        // --- Salutations et politesse ---
        new(new[] { " bonjour ", " salut ", " hello ", " coucou ", " bonsoir ", " hey ", " yo ", " slt ", " bjr " }, 2, _ =>
            Pick("Bonjour ! 😊 Comment puis-je t'aider aujourd'hui ?",
                 "Salut ! Je suis là. Une question sur la sécurité, ou un fichier à vérifier ?",
                 "Coucou ! Content de te voir. Qu'est-ce que je peux faire pour toi ?")),
        new(new[] { " bye ", " au revoir ", " a plus ", " a bientot ", " a tout a l'heure ", " bonne nuit ", " ciao ", " salut a+ ", " a+ ", " tchao " }, 4, _ =>
            Pick("Au revoir ! 👋 Reste prudent en ligne, et reviens quand tu veux.",
                 "À bientôt ! N'oublie pas : en cas de doute sur un fichier, ne l'ouvre pas. 🛡️",
                 "Bye ! Passe une bonne journée, et garde ton antivirus activé. 😉")),
        new(new[] { " merci ", " thanks ", " thank you ", " mrc " }, 4, _ =>
            Pick("Avec plaisir ! 😊", "De rien, c'est mon travail ! 🛡️", "Je t'en prie. Autre chose ?")),
        new(new[] { " ca va ", " comment vas tu ", " comment tu vas ", " tu vas bien ", " la forme ", " comment ca va " }, 8, _ =>
            Pick("Ça va très bien, merci ! Je surveille ton ordinateur tranquillement. Et toi, ça va ?",
                 "Super bien ! Aucun virus en vue de mon côté. 😄 Et toi ?")),
        new(new[] { " oui ", " ok ", " okay ", " d'accord ", " dac ", " super ", " cool ", " genial ", " parfait ", " top ", " ah ok ", " je vois " }, 3, _ =>
            Pick("Parfait ! 👍 Autre chose ?", "Super. Tu veux en savoir plus sur un autre sujet ?", "D'accord ! Je suis là si besoin.")),
        new(new[] { " non ", " non merci ", " pas besoin ", " rien " }, 3, _ =>
            "D'accord, pas de souci. Je reste disponible si tu as une question. 🙂"),
        new(new[] { " je vais bien ", " ca va bien ", " tres bien ", " bien et toi " }, 6, _ =>
            "Tant mieux ! 😊 Qu'est-ce que je peux faire pour toi ?"),
        new(new[] { " ca va pas ", " je vais mal ", " pas bien ", " je suis triste ", " triste ", " deprime ", " je me sens seul " }, 10, _ =>
            "Je suis désolé que ça n'aille pas. 💙 Je ne suis qu'un assistant d'antivirus, mais en parler à quelqu'un de confiance " +
            "(un ami, un parent, un professeur) aide souvent beaucoup. Si c'est très difficile, n'hésite pas à appeler un service d'écoute de ton pays."),

        // --- Identité ---
        new(new[] { " qui es tu ", " tu es qui ", " t'es qui ", " qui est tu ", " presente toi ", " c'est quoi ton nom ", " comment tu t'appelles ", " ton nom " }, 8, _ =>
            "Je suis Shieldy 🛡️, l'assistant de l'antivirus AIShield. J'explique avec des mots simples pourquoi un fichier peut être dangereux, " +
            "comment fonctionnent les virus et les arnaques, et comment te protéger. Je peux aussi analyser un fichier pour toi."),
        new(new[] { " tu es une ia ", " t'es une ia ", " tu es un robot ", " tu es humain ", " es tu humain ", " tu es une intelligence artificielle ", " es tu une ia " }, 9, _ =>
            "Oui, je suis un programme, pas un humain. 🤖 Ma partie conversation fonctionne surtout avec une base de connaissances " +
            "(plus de 140 sujets) préparée à l'avance, donc je ne peux pas inventer de fausses informations. " +
            "Si une IA générative locale est installée (Ollama), je peux aussi répondre aux questions de culture générale."),
        new(new[] { " qui t'a cree ", " qui t'a fait ", " qui t'a programme ", " ton createur ", " qui t'a concu " }, 9, _ =>
            "J'ai été créé par une équipe de 5 étudiants en Bachelor Informatique et Intelligence Artificielle, dans le cadre du projet AIShield : " +
            "un antivirus en C# avec signatures, heuristique, intelligence artificielle, quarantaine chiffrée et miniSOC."),
        new(new[] { " tu sers a quoi ", " tu fais quoi ", " que peux tu faire ", " tu peux faire quoi ", " a quoi tu sers ", " ton role " }, 8, _ =>
            "Je peux :\n• analyser un fichier et t'expliquer simplement s'il est dangereux et pourquoi ;\n" +
            "• t'expliquer les menaces que l'antivirus a trouvées ;\n• répondre à tes questions sur les virus, les arnaques, les mots de passe, la vie privée… ;\n" +
            "• te donner l'heure, la date, faire un petit calcul ou te raconter une blague. 😄\nTape « sujets » pour voir tout ce que je connais."),
        new(new[] { " quel age ", " ton age ", " tu as quel age " }, 8, _ =>
            "Je suis tout jeune : je suis né en décembre 2026 avec le projet AIShield ! 🎂"),

        // --- Heure et date ---
        new(new[] { " quelle heure ", " il est quelle heure ", " l'heure " }, 8, _ =>
            $"Il est {DateTime.Now:HH:mm}. ⏰"),
        new(new[] { " quelle date ", " quel jour ", " on est le combien ", " la date ", " date d'aujourd'hui ", " aujourd'hui on est " }, 9, _ =>
            $"Nous sommes le {DateTime.Now.ToString("dddd d MMMM yyyy", Fr)}. 📅"),
        new(new[] { " quelle annee ", " on est en quelle annee " }, 8, _ =>
            $"Nous sommes en {DateTime.Now.Year}."),

        // --- Humour ---
        new(new[] { " blague ", " raconte une blague ", " fais moi rire ", " une blague ", " humour ", " drole " }, 10, _ =>
            Pick("Pourquoi l'ordinateur est-il allé chez le médecin ? Parce qu'il avait un virus ! 🤒💻",
                 "Quel est le comble pour un antivirus ? Se faire mettre en quarantaine ! 😄",
                 "Pourquoi les pirates n'aiment pas la nature ? Parce qu'il y a trop de pare-feu… euh, de feux de forêt ! 🔥",
                 "Mon mot de passe, c'est « incorrect ». Comme ça, quand je me trompe, l'ordinateur me le rappelle : « Votre mot de passe est incorrect ». 😅",
                 "Combien de hackers faut-il pour changer une ampoule ? Aucun : ils préfèrent travailler dans le noir. 🕶️")),

        // --- Réactions ---
        new(new[] { " tu es nul ", " t'es nul ", " tu sers a rien ", " nul ", " idiot ", " bete ", " stupide " }, 4, _ =>
            "Désolé si ma réponse ne t'a pas aidé. 😕 Reformule ta question autrement, ou tape « sujets » pour voir ce que je connais. Je fais de mon mieux !"),
        new(new[] { " tu es fort ", " t'es fort ", " bravo ", " bien joue ", " tu es genial ", " t'es genial ", " je t'aime bien " }, 8, _ =>
            Pick("Merci beaucoup ! 😊 Ça me fait plaisir.", "Merci ! C'est l'équipe AIShield qu'il faut féliciter. 🛡️")),
        new(new[] { " je n'ai pas compris ", " j'ai pas compris ", " pas compris ", " je comprends pas ", " je ne comprends pas ", " plus simple ", " explique mieux " }, 10, _ =>
            "Pas de souci ! Pose-moi ta question avec d'autres mots, ou demande « un exemple ? » : un exemple concret rend souvent les choses plus claires. 🙂"),
        new(new[] { " lol ", " mdr ", " haha ", " hihi ", " ptdr " }, 3, _ =>
            "😄 Content que ça te fasse rire !"),
    };

    /// <summary>Essaie de répondre à une phrase de conversation courante. Renvoie false si ce n'en est pas une.</summary>
    public static bool TryReply(string normalizedQuestion, out string reply)
    {
        string q = " " + normalizedQuestion.Trim() + " ";
        int words = normalizedQuestion.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;

        // Calcul simple : « combien font 12 x 7 », « 15 + 27 ».
        if (TryCompute(normalizedQuestion, out reply)) return true;

        foreach (var rule in Rules)
        {
            if (words <= rule.MaxWords && rule.Patterns.Any(p => q.Contains(p)))
            {
                reply = rule.Reply(q);
                return true;
            }
        }

        reply = "";
        return false;
    }

    private static readonly Regex MathExpression = new(@"^[\d\s\+\-\*/x×÷\(\)\.,]+$");

    private static bool TryCompute(string q, out string reply)
    {
        reply = "";
        string expr = q.Replace("combien font", "").Replace("combien fait", "").Replace("calcule", "")
                       .Replace("fois", "*").Replace("plus", "+").Replace("moins", "-").Replace("divise par", "/")
                       .Replace(" x ", " * ").Replace("×", "*").Replace("÷", "/").Replace(",", ".").Trim();

        if (expr.Length == 0 || !expr.Any(char.IsDigit) || !expr.Any(c => "+-*/".Contains(c)) || !MathExpression.IsMatch(expr))
            return false;

        try
        {
            object? value = new DataTable().Compute(expr.Replace("x", "*"), null);
            double result = Convert.ToDouble(value, CultureInfo.InvariantCulture);
            if (double.IsInfinity(result) || double.IsNaN(result))
            {
                reply = "Ce calcul n'a pas de résultat (une division par zéro, peut-être ?). 🤔";
                return true;
            }
            reply = $"{expr} = {result.ToString("0.####", Fr)} 🧮";
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Réponse polie quand la question sort du domaine et qu'aucune IA générative n'est disponible.</summary>
    public static string OutOfScope() =>
        "Bonne question ! 🤔 Mais je suis surtout spécialisé dans la sécurité informatique, et je n'ai pas de réponse fiable à ça " +
        "dans ma base de connaissances (je préfère ne pas inventer).\n\n" +
        "Je peux répondre aux questions de culture générale si l'IA locale (Ollama) est installée sur cet ordinateur. " +
        "Sinon, pose-moi une question sur les virus, les arnaques, les mots de passe, Internet ou les ordinateurs : tape « sujets » pour voir la liste.";
}
