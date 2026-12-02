using System.Globalization;
using System.Text;
using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.UI.Services;

/// <summary>
/// Assistant pédagogique « Shieldy » : explique, avec des mots simples et des comparaisons de la vie
/// courante, pourquoi un fichier est dangereux et ce qu'il faut faire.
///
/// Fonctionne entièrement hors ligne, par règles : il ne transmet rien sur Internet et ne s'appuie que sur
/// les résultats réels des moteurs (signatures, heuristique, IA). Il ne peut donc pas inventer une menace.
/// </summary>
public static class VirusAssistant
{
    public const string Name = "Shieldy";

    public static string Welcome() =>
        "Bonjour ! Je suis Shieldy, l'assistant de ton antivirus. 🛡️\n\n" +
        "Je t'explique avec des mots simples pourquoi un fichier peut être dangereux, et ce qu'il faut faire.\n\n" +
        "Tu peux :\n" +
        "• cliquer sur « Analyser un fichier » : je l'examine et je t'explique le résultat ;\n" +
        "• cliquer sur « Expliquer mes menaces » : je t'explique ce que l'antivirus a déjà trouvé ;\n" +
        $"• ou me poser une question : je connais {TopicCount} sujets (virus, arnaques, attaques, protection, vie privée, " +
        "bases de l'informatique, malwares célèbres, métiers…). Tape « sujets » pour voir la liste.\n" +
        "• je sais aussi discuter un peu, donner l'heure et la date, faire un calcul ou raconter une blague. 😄\n\n" +
        "Après une réponse, tu peux continuer : « comment il fonctionne ? », « comment s'en protéger ? », « un exemple ? ».";

    // ------------------------------------------------------------------------------------------
    //  Explication d'un résultat d'analyse
    // ------------------------------------------------------------------------------------------

    public static string ExplainScan(ScanResult r)
    {
        string fileName = Path.GetFileName(r.File.Path);
        var sb = new StringBuilder();

        if (r.NotApplicable && r.Evidence.Count == 0)
        {
            sb.AppendLine($"J'ai regardé « {fileName} » : aucun de mes outils n'a trouvé quelque chose d'anormal.");
            sb.AppendLine();
            sb.AppendLine("Ça veut dire qu'il ne ressemble à aucun virus que je connais. Ça ne garantit pas à 100 % qu'il est sain : " +
                          "ouvre seulement les fichiers qui viennent de personnes ou de sites de confiance.");
            return sb.ToString().TrimEnd();
        }

        sb.AppendLine($"Voici ce que je pense de « {fileName} » :");
        sb.AppendLine();
        sb.AppendLine(Verdict(r.Level, r.Score));

        var reasons = r.Evidence.Where(e => e.Weight > 0).OrderByDescending(e => e.Weight).ToList();
        if (reasons.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Pourquoi ? Voici les indices que j'ai trouvés :");
            var seen = new HashSet<string>();
            foreach (var e in reasons)
            {
                string text = ExplainEvidence(e);
                if (seen.Add(text)) sb.AppendLine("• " + text);
            }
        }

        if (r.IsDegraded)
        {
            sb.AppendLine();
            sb.AppendLine("⚠ Un de mes outils n'a pas pu travailler correctement : mon avis est donc moins sûr que d'habitude.");
        }

        sb.AppendLine();
        sb.AppendLine(Advice(r.Level));
        return sb.ToString().TrimEnd();
    }

    public static string ExplainThreat(ThreatAlert t)
    {
        string fileName = Path.GetFileName(t.FilePath);
        var sb = new StringBuilder();
        sb.AppendLine($"📄 « {fileName} » — niveau {Formatters.LevelLabel(t.Level)}" +
                      (t.IsQuarantined ? " (déjà en quarantaine ✅)" : ""));
        sb.AppendLine(Verdict(t.Level, null));

        string? hint = ExplainText(t.Detail);
        if (hint is not null) sb.AppendLine("Indice principal : " + hint);

        if (!t.IsQuarantined) sb.AppendLine(Advice(t.Level));
        return sb.ToString().TrimEnd();
    }

    private static string Verdict(ThreatLevel level, double? score)
    {
        string pct = score is null ? "" : $" (score {Math.Round(score.Value * 100):0} %)";
        return level switch
        {
            ThreatLevel.Critique =>
                $"🔴 Très dangereux{pct}. C'est presque sûrement un virus. " +
                "C'est comme une personne que la police connaît déjà : on sait qu'elle fait du mal.",
            ThreatLevel.Eleve =>
                $"🟠 Suspect{pct}. Plusieurs indices font penser à un virus. " +
                "C'est comme quelqu'un qui porte une cagoule et rôde autour des maisons : ce n'est pas une preuve, mais c'est inquiétant.",
            ThreatLevel.Moyen =>
                $"🟡 Un peu bizarre{pct}. J'ai trouvé un indice, mais beaucoup de fichiers normaux en ont aussi. " +
                "C'est comme un inconnu qui sonne à la porte : souvent ce n'est rien, mais on vérifie avant d'ouvrir.",
            _ =>
                $"🟢 Plutôt rassurant{pct}. Je n'ai rien trouvé de vraiment inquiétant."
        };
    }

    private static string Advice(ThreatLevel level) => level switch
    {
        ThreatLevel.Critique =>
            "👉 Que faire : ne l'ouvre surtout pas. Va dans « Menaces détectées » et clique sur « Mettre en quarantaine ». " +
            "La quarantaine, c'est une cage fermée à clé : le virus ne peut plus rien faire, mais tu pourras le récupérer si c'était une erreur.",
        ThreatLevel.Eleve =>
            "👉 Que faire : si tu ne sais pas d'où vient ce fichier, mets-le en quarantaine. " +
            "Si tu l'as téléchargé toi-même sur un site officiel (par exemple un installateur connu), c'est peut-être une fausse alerte.",
        ThreatLevel.Moyen =>
            "👉 Que faire : demande-toi si tu connais ce fichier. Si oui, tu peux l'ignorer. Si non, mets-le en quarantaine par prudence.",
        _ =>
            "👉 Que faire : rien de spécial. Continue à faire attention à ce que tu télécharges."
    };

    /// <summary>Traduit un indice technique en explication simple, avec une comparaison.</summary>
    public static string ExplainEvidence(Evidence e)
    {
        string n = Normalize(e.Name);

        if (n.StartsWith("ia:") || n.StartsWith("ia "))
        {
            if (n.Contains("entropie"))
                return "L'intelligence artificielle a remarqué que le fichier est très « mélangé », comme une valise remplie de papier " +
                       "froissé et fermée à clé : on ne peut pas voir ce qu'il y a dedans. Les virus font souvent ça pour se cacher.";
            if (n.Contains("section"))
                return "L'IA a regardé comment le fichier est rangé à l'intérieur (ses « tiroirs »). " +
                       "Son rangement ressemble à celui de virus qu'elle a déjà vus.";
            if (n.Contains("table") || n.Contains("import") || n.Contains("export"))
                return "L'IA a regardé la liste des « outils » que le programme veut utiliser. " +
                       "Cette liste ressemble à celle de programmes malveillants.";
            if (n.Contains("taille"))
                return "L'IA a tenu compte de la taille du fichier : elle ressemble à celle de virus qu'elle connaît.";
            return "L'intelligence artificielle a comparé ce fichier à des milliers d'exemples : il ressemble à des virus. " +
                   "Comme un médecin qui reconnaît une maladie à ses symptômes.";
        }

        return ExplainText(e.Name) ?? ExplainText(e.Explanation) ?? e.Explanation;
    }

    private static string? ExplainText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string n = Normalize(raw);

        if (n.Contains("double extension"))
            return "Le fichier est déguisé : son nom ressemble à un document (par exemple « facture.pdf ») mais c'est en réalité " +
                   "un programme (« facture.pdf.exe »). C'est comme un loup déguisé en mouton.";
        if (n.Contains("deguise"))
            return "Le fichier fait semblant d'être une image ou un document, alors qu'à l'intérieur c'est un programme qui peut agir sur l'ordinateur. " +
                   "C'est comme un cadeau dont l'emballage dit « bonbons » mais qui contient autre chose.";
        if (n.Contains("emplacement"))
            return "Ce programme se trouve dans un dossier où arrivent souvent les fichiers venus d'Internet (Téléchargements, dossiers temporaires). " +
                   "C'est comme un inconnu qui attend devant la porte : pas forcément méchant, mais on fait attention.";
        if (n.Contains("entropie") || n.Contains("packer") || n.Contains("compress"))
            return "Le contenu est compressé ou chiffré, comme une lettre écrite en code secret et cachée dans une boîte fermée. " +
                   "Les virus se cachent souvent ainsi pour ne pas être reconnus.";
        if (n.Contains("injection"))
            return "Le programme sait comment entrer dans d'autres programmes pour les contrôler, comme quelqu'un qui manipule une marionnette. " +
                   "C'est une technique typique des virus.";
        if (n.Contains("telechargement") || n.Contains("download"))
            return "Le programme sait télécharger d'autres fichiers depuis Internet sans te demander. " +
                   "C'est comme un intrus qui ouvre la porte et appelle ses amis pour qu'ils entrent aussi.";
        if (n.Contains("sabotage") || n.Contains("vssadmin") || n.Contains("shadow"))
            return "Le fichier contient des ordres pour effacer les copies de secours de l'ordinateur. C'est ce que font les rançongiciels : " +
                   "ils détruisent les photocopies de tes devoirs avant de cacher les originaux et de demander de l'argent pour les rendre.";
        if (n.Contains("encode") || n.Contains("base64"))
            return "Le fichier contient des instructions écrites en code secret, pour que personne ne puisse les lire facilement. " +
                   "Un programme honnête n'a en général pas besoin de se cacher comme ça.";
        if (n.Contains("signature") || n.Contains("connu") || n.Contains("eicar"))
            return "Ce fichier est exactement identique à un virus déjà connu et répertorié. C'est comme une photo de voleur affichée " +
                   "au commissariat : on l'a reconnu à coup sûr.";
        if (n.Contains("illisible") || n.Contains("inaccessible") || n.Contains("introuvable"))
            return "Je n'ai pas pu lire ce fichier (il est peut-être utilisé par un autre programme ou protégé). Je ne peux donc pas donner d'avis sûr.";
        if (n.Contains("indisponible"))
            return "Un de mes outils d'analyse n'était pas disponible : mon avis est moins complet.";
        return null;
    }


    // ------------------------------------------------------------------------------------------
    //  Questions libres : base de connaissances par sujet
    // ------------------------------------------------------------------------------------------

    /// <summary>Un sujet que Shieldy sait expliquer, sous quatre angles.</summary>
    private sealed record Topic(string Key, string Title, string[] Keywords, string What, string How, string Protect, string Example);

    private enum Aspect { What, How, Protect, Example }

    private static readonly Topic[] BuiltInTopics =
    {
        new("virus", "un virus", new[] { "virus", "malware", "logiciel malveillant", "programme malveillant", "maliciel" },
            "Un virus (ou « logiciel malveillant »), c'est un programme fabriqué pour faire du mal : voler tes informations, abîmer tes fichiers, " +
            "espionner ou bloquer l'ordinateur. C'est comme un microbe pour l'ordinateur.",
            "Il entre souvent caché dans quelque chose qui a l'air normal (un jeu gratuit, une pièce jointe, une fausse facture). " +
            "Quand tu l'ouvres, il se lance, s'installe en cachette et fait son travail : copier tes données, se propager, ou obéir à un pirate. " +
            "Comme un microbe : il entre par une petite porte, puis il se multiplie.",
            "Télécharge seulement depuis des sites officiels, n'ouvre pas les pièces jointes inattendues, fais les mises à jour de Windows " +
            "et garde l'antivirus activé.",
            "Exemple : tu télécharges « Minecraft gratuit.exe » sur un site inconnu. Le jeu ne marche pas, mais en secret le programme a volé tes mots de passe."),

        new("mitm", "l'attaque de l'homme du milieu", new[] { "homme du milieu", "man in the middle", "mitm", "intercept", "interception" },
            "L'attaque de « l'homme du milieu », c'est quand un pirate se place en secret entre toi et le site ou la personne avec qui tu parles. " +
            "Tu crois parler directement à ta banque, mais tout passe par lui : il peut lire et même modifier les messages.",
            "C'est comme un facteur malhonnête : tu écris une lettre à ton ami, le facteur l'ouvre, la lit, change peut-être un mot, la referme et la livre. " +
            "Ni toi ni ton ami ne vous en rendez compte. En informatique, ça arrive souvent sur un Wi-Fi public piégé (café, gare, aéroport) : " +
            "le pirate crée un faux réseau « Wifi_Gratuit » et tout ce qui passe dessus transite par son ordinateur.",
            "Vérifie le cadenas et « https:// » dans la barre d'adresse, évite de te connecter à ta banque sur un Wi-Fi public, " +
            "méfie-toi des réseaux Wi-Fi sans mot de passe, et utilise un VPN si tu dois vraiment utiliser un Wi-Fi public.",
            "Exemple : à l'aéroport, tu te connectes à « Free_Airport_WiFi ». C'est le réseau d'un pirate assis à côté : il voit les sites que tu visites " +
            "et peut te montrer une fausse page de connexion."),

        new("phishing", "l'hameçonnage (phishing)", new[] { "phishing", "hameconnage", "faux mail", "faux message", "faux site", "arnaque", "escroquerie" },
            "L'hameçonnage (ou « phishing »), c'est une arnaque où un pirate se fait passer pour quelqu'un de confiance (ta banque, Netflix, la poste, un ami) " +
            "pour te faire donner tes mots de passe ou ton argent. C'est comme une pêche : le faux message est l'appât, et c'est toi le poisson.",
            "Tu reçois un message qui fait peur ou qui promet un cadeau (« ton compte sera bloqué ! », « tu as gagné un iPhone ! »). " +
            "Il contient un lien vers un faux site qui ressemble au vrai. Si tu tapes ton mot de passe, le pirate le reçoit aussitôt.",
            "Ne clique pas sur les liens des messages inattendus : va toi-même sur le site officiel. Regarde bien l'adresse de l'expéditeur et du site " +
            "(par exemple « paypa1.com » au lieu de « paypal.com »). Une vraie banque ne te demande jamais ton mot de passe par message.",
            "Exemple : un SMS dit « Votre colis est bloqué, payez 1,99 € ici ». Le lien mène à un faux site qui vole ta carte bancaire."),

        new("ransomware", "un rançongiciel", new[] { "rancongiciel", "ransomware", "rancon" },
            "Un rançongiciel (ou « ransomware »), c'est un virus qui enferme tes fichiers (photos, devoirs, documents) dans un coffre dont lui seul a la clé, " +
            "puis demande de l'argent pour te la rendre.",
            "Une fois lancé, il chiffre tes fichiers un par un avec un code secret : ils deviennent illisibles. Il efface souvent les copies de secours de Windows, " +
            "puis affiche un message : « Payez pour récupérer vos fichiers ». Même en payant, rien ne garantit qu'on récupère tout.",
            "Garde une copie de tes fichiers importants sur une clé USB ou un disque que tu débranches ensuite, n'ouvre pas les pièces jointes douteuses " +
            "et fais les mises à jour. L'antivirus repère d'ailleurs les commandes qui effacent les sauvegardes.",
            "Exemple : WannaCry, en 2017, a bloqué des centaines de milliers d'ordinateurs dans le monde, y compris dans des hôpitaux."),

        new("trojan", "un cheval de Troie", new[] { "cheval de troie", "troyen", "trojan" },
            "Un cheval de Troie, c'est un programme qui fait semblant d'être gentil (un jeu, un logiciel gratuit, une facture) mais qui cache un piège.",
            "Comme dans la légende : les Troyens ont fait entrer dans leur ville un beau cheval en bois offert en cadeau… rempli de soldats ennemis. " +
            "Le programme fait ce qu'il promet (ou fait semblant), et pendant ce temps il ouvre une porte au pirate.",
            "Méfie-toi des logiciels « gratuits » qui devraient être payants (cracks, jeux piratés) : c'est le déguisement préféré des chevaux de Troie.",
            "Exemple : un « générateur de V-Bucks gratuit » qui, en réalité, installe un programme qui laisse un pirate contrôler l'ordinateur."),

        new("worm", "un ver informatique", new[] { "ver informatique", " ver ", " vers ", "worm" },
            "Un ver, c'est un virus qui se copie tout seul d'ordinateur en ordinateur, sans que personne n'ait besoin de l'ouvrir.",
            "Il cherche sur le réseau (Internet, réseau de l'école ou de la maison) des ordinateurs qui ont une faille non corrigée, s'y installe, " +
            "puis recommence depuis ce nouvel ordinateur. C'est comme une rumeur qui se propage toute seule de personne en personne.",
            "Les mises à jour de Windows corrigent les failles qu'utilisent les vers : c'est la meilleure protection. Un pare-feu activé aide aussi.",
            "Exemple : WannaCry était aussi un ver : il passait tout seul d'un ordinateur à l'autre grâce à une faille de Windows non mise à jour."),

        new("spyware", "un logiciel espion", new[] { "espion", "spyware", "keylogger", "enregistreur de frappe", "clavier" },
            "Un logiciel espion, c'est un programme caché qui observe ce que tu fais : les sites visités, ce que tu tapes au clavier, parfois même la webcam.",
            "Il s'installe discrètement et envoie régulièrement ce qu'il a vu à un pirate. Un « keylogger » enregistre chaque touche que tu tapes, " +
            "donc aussi tes mots de passe. C'est comme quelqu'un qui regarderait par-dessus ton épaule sans que tu le voies.",
            "Antivirus activé, programmes téléchargés uniquement depuis des sites officiels, et double authentification sur tes comptes importants : " +
            "même si ton mot de passe est volé, le pirate ne pourra pas entrer.",
            "Exemple : AgentTesla, un espion très répandu, vole les mots de passe enregistrés dans le navigateur et les envoie par e-mail au pirate."),

        new("stealer", "un voleur de données (stealer)", new[] { "stealer", "voleur", "vol de mot de passe", "vol de donnees", "infostealer" },
            "Un « stealer » (voleur), c'est un virus spécialisé dans le vol : mots de passe, comptes, cookies de connexion, portefeuilles de cryptomonnaies.",
            "Il fouille très vite les endroits où l'ordinateur range ces informations (le navigateur, les jeux, les applications), les rassemble dans un paquet " +
            "et l'envoie au pirate, souvent en quelques secondes. Comme un pickpocket invisible qui vide tes poches et s'en va.",
            "Si tu penses en avoir eu un : change tes mots de passe depuis un autre appareil sain, active la double authentification " +
            "et déconnecte toutes les sessions de tes comptes.",
            "Exemple : LummaStealer et RedLine sont des voleurs très courants, souvent cachés dans de faux logiciels gratuits."),

        new("rat", "un cheval de Troie d'accès à distance (RAT)", new[] { " rat ", "acces a distance", "controle a distance", "prise de controle", "backdoor", "porte derobee" },
            "Un RAT (« Remote Access Trojan »), c'est un programme qui permet à un pirate de contrôler ton ordinateur à distance, comme s'il était assis devant.",
            "Une fois installé, il ouvre une porte secrète (une « porte dérobée ») et attend les ordres du pirate : ouvrir des fichiers, allumer la webcam, " +
            "télécharger d'autres virus. C'est comme donner sans le savoir un double de tes clés à un cambrioleur.",
            "Antivirus, mises à jour, et ne jamais installer de programme envoyé par un inconnu. Si l'ordinateur agit tout seul (souris qui bouge, voyant de webcam), " +
            "débranche Internet et demande de l'aide.",
            "Exemple : njRAT et AsyncRAT sont des RAT très connus."),

        new("adware", "un logiciel publicitaire", new[] { "adware", "publicite", "pub ", "pop-up", "popup" },
            "Un logiciel publicitaire (« adware »), c'est un programme qui affiche plein de publicités non désirées et change parfois ta page d'accueil.",
            "Il s'installe souvent en même temps qu'un logiciel gratuit (case pré-cochée pendant l'installation), puis ouvre des fenêtres de pub " +
            "ou redirige tes recherches pour gagner de l'argent.",
            "Pendant une installation, choisis « Personnalisée » et décoche les logiciels en plus. Désinstalle les programmes que tu ne reconnais pas.",
            "Exemple : après avoir installé un convertisseur vidéo gratuit, ton navigateur ouvre tout seul des pages de casino."),

        new("rootkit", "un rootkit", new[] { "rootkit" },
            "Un rootkit, c'est un virus spécialisé dans la cachette : il se glisse au plus profond du système pour devenir invisible, même pour certains antivirus.",
            "Il modifie les parties de Windows qui listent les fichiers et les programmes, pour s'effacer de ces listes. C'est comme un intrus " +
            "qui se cacherait dans les murs de la maison.",
            "Mises à jour, antivirus, et ne pas utiliser de compte administrateur pour tout. En cas de doute sérieux, une réinstallation propre est souvent la seule solution sûre.",
            "Exemple : certains rootkits se lancent même avant Windows, au démarrage de l'ordinateur."),

        new("botnet", "un botnet", new[] { "botnet", "zombie", "reseau de robots" },
            "Un botnet, c'est une armée d'ordinateurs infectés (des « zombies ») que le pirate contrôle tous en même temps.",
            "Chaque ordinateur infecté attend les ordres. Le pirate peut alors leur demander d'envoyer des millions de spams ou d'attaquer un site tous ensemble. " +
            "Le propriétaire ne remarque souvent rien, à part un ordinateur un peu plus lent.",
            "Antivirus et mises à jour, et changer les mots de passe par défaut des objets connectés (box, caméras), qui sont souvent recrutés dans les botnets.",
            "Exemple : le botnet Mirai a utilisé des caméras connectées pour bloquer de grands sites Internet en 2016."),

        new("ddos", "une attaque par déni de service (DDoS)", new[] { "ddos", "deni de service", "dos " },
            "Une attaque DDoS, c'est quand des milliers d'ordinateurs envoient en même temps des demandes à un site pour le saturer et le faire tomber.",
            "C'est comme si des milliers de personnes appelaient une pizzeria en même temps : la ligne est occupée et les vrais clients ne peuvent plus commander. " +
            "Le pirate utilise souvent un botnet pour envoyer toutes ces demandes.",
            "C'est surtout l'affaire des entreprises (protections spéciales de leurs serveurs). Toi, tu évites que ton ordinateur fasse partie de l'armée : antivirus et mises à jour.",
            "Exemple : un jeu en ligne devient inaccessible pendant des heures parce qu'il est inondé de fausses connexions."),

        new("zeroday", "une faille « zero-day »", new[] { "zero day", "zero-day", "0day", "faille", "vulnerabilite", "exploit" },
            "Une faille, c'est une erreur dans un programme qui permet à un pirate d'y entrer. Une faille « zero-day » est une faille que personne " +
            "ne connaît encore, à part le pirate : le fabricant a eu « zéro jour » pour la corriger.",
            "Le pirate écrit un « exploit », un petit programme qui utilise cette erreur, comme une clé fabriquée pour une serrure défectueuse. " +
            "Tant que le fabricant ne publie pas de correctif, tout le monde est exposé.",
            "Fais les mises à jour dès qu'elles sortent : elles bouchent les failles connues. Et l'IA de l'antivirus peut repérer un programme suspect " +
            "même s'il utilise une faille encore inconnue.",
            "Exemple : une faille dans un navigateur permet d'installer un virus simplement en visitant une page piégée."),

        new("social", "l'ingénierie sociale", new[] { "ingenierie sociale", "manipulation", "faux support", "faux technicien" },
            "L'ingénierie sociale, c'est pirater les gens plutôt que les ordinateurs : le pirate te manipule pour que tu fasses toi-même l'erreur.",
            "Il joue sur la peur, l'urgence, la curiosité ou la gentillesse : un faux technicien Microsoft qui t'appelle, un faux chef qui demande un virement urgent, " +
            "une clé USB « Photos privées » laissée par terre.",
            "Prends toujours le temps de vérifier : raccroche et rappelle le vrai numéro officiel. Personne de sérieux ne te demande ton mot de passe. " +
            "Ne branche pas une clé USB trouvée.",
            "Exemple : une fenêtre affiche « Votre PC est infecté ! Appelez le 0800… ». C'est une arnaque : Windows ne fait jamais ça."),

        new("cryptojacking", "le cryptojacking", new[] { "cryptojacking", "minage", "mineur", "crypto", "bitcoin" },
            "Le cryptojacking, c'est quand un pirate utilise en cachette la puissance de ton ordinateur pour fabriquer de la cryptomonnaie à son profit.",
            "Un petit programme fait calculer ton processeur à fond en permanence. Toi, tu vois juste un ordinateur lent, qui chauffe et dont le ventilateur tourne fort. " +
            "C'est comme quelqu'un qui brancherait sa voiture électrique sur ta prise sans te le dire.",
            "Antivirus, et surveiller le Gestionnaire des tâches : un programme inconnu qui utilise beaucoup le processeur sans raison est suspect.",
            "Exemple : un faux jeu gratuit fait tourner un mineur dès que l'ordinateur est inactif."),

        new("password", "un bon mot de passe", new[] { "mot de passe", "mots de passe", "password", " mdp ", "mot de passe fort" },
            "Un mot de passe, c'est la clé de tes comptes. Un bon mot de passe est long, unique pour chaque site, et difficile à deviner.",
            "Les pirates essaient des millions de mots de passe courants (« 123456 », « azerty », ton prénom + ta date de naissance) avec des programmes très rapides. " +
            "Et s'ils volent ton mot de passe sur un site, ils l'essaient sur tous les autres. La double authentification ajoute une deuxième clé (un code reçu sur ton téléphone).",
            "Utilise une phrase longue (par exemple « MonChatMangeDesCroquettes!2026 »), un mot de passe différent par site, un gestionnaire de mots de passe, " +
            "et active la double authentification sur tes comptes importants.",
            "Exemple : « Joyce2005 » se casse en quelques secondes ; « Le-Lion-Dort-Sous-La-Pluie-7 » prendrait des siècles."),

        new("firewall", "un pare-feu", new[] { "pare-feu", "parefeu", "firewall" },
            "Un pare-feu, c'est le gardien de la porte réseau de l'ordinateur : il décide quelles connexions ont le droit d'entrer et de sortir.",
            "Il compare chaque connexion à une liste de règles. Une connexion non autorisée est bloquée, comme un videur à l'entrée d'une salle qui vérifie la liste des invités.",
            "Laisse le pare-feu Windows activé, et n'autorise pas un programme inconnu quand Windows te le demande.",
            "Exemple : un ver qui essaie d'entrer par le réseau est stoppé par le pare-feu avant même d'atteindre tes fichiers."),

        new("vpn", "un VPN", new[] { "vpn" },
            "Un VPN, c'est un tunnel secret pour ta connexion Internet : tout ce que tu envoies est chiffré jusqu'au serveur du VPN.",
            "Même sur un Wi-Fi public, quelqu'un qui espionne le réseau ne voit qu'un flux de données illisibles. C'est comme envoyer ton courrier dans une valise fermée à clé.",
            "Utile sur les Wi-Fi publics. Choisis un VPN reconnu : un VPN gratuit douteux peut lui-même espionner ta connexion.",
            "Exemple : à la gare, avec un VPN, un pirate « homme du milieu » ne peut pas lire ce que tu fais."),

        new("https", "le cadenas HTTPS", new[] { "https", "cadenas", "certificat", "site securise" },
            "HTTPS, c'est la version sécurisée des sites web : les échanges entre toi et le site sont chiffrés, et le cadenas montre qu'on parle bien au bon site.",
            "Ton navigateur et le site se mettent d'accord sur un code secret que personne d'autre ne connaît. Un espion qui intercepte les données ne voit que du charabia.",
            "Ne tape jamais de mot de passe ou de carte bancaire sur un site sans cadenas. Attention : un faux site peut aussi avoir un cadenas, vérifie aussi l'adresse.",
            "Exemple : « https://www.mabanque.com » avec un cadenas est sûr ; « http://mabanque-securite.xyz » ne l'est pas."),

        new("update", "les mises à jour", new[] { "mise a jour", "mises a jour", "update", "correctif", "patch" },
            "Les mises à jour, ce sont les réparations envoyées par les fabricants pour boucher les failles de sécurité découvertes dans leurs programmes.",
            "Quand une faille est découverte, le fabricant écrit un correctif et l'envoie à tout le monde. Les pirates, eux, attaquent justement les ordinateurs pas encore mis à jour.",
            "Active les mises à jour automatiques de Windows, du navigateur et de tes applications, et redémarre l'ordinateur quand on te le demande.",
            "Exemple : WannaCry n'a infecté que les ordinateurs qui n'avaient pas installé un correctif sorti deux mois plus tôt."),

        new("backup", "les sauvegardes", new[] { "sauvegarde", "backup", "copie de secours" },
            "Une sauvegarde, c'est une copie de tes fichiers importants rangée ailleurs que sur l'ordinateur.",
            "Si un rançongiciel bloque tes fichiers, si le disque tombe en panne ou si l'ordinateur est volé, tu récupères tout depuis la copie. " +
            "C'est la meilleure assurance contre les rançongiciels.",
            "Copie régulièrement tes fichiers sur une clé USB ou un disque externe que tu débranches ensuite, ou dans un stockage en ligne fiable.",
            "Exemple : un rançongiciel chiffre tes photos, mais tu les as sur un disque débranché : tu nettoies l'ordinateur et tu les remets."),

        new("wifi", "le Wi-Fi public", new[] { "wifi", "wi-fi", "reseau public", "hotspot" },
            "Un Wi-Fi public (café, gare, hôtel), c'est un réseau partagé avec des inconnus. Certains peuvent être piégés par des pirates.",
            "Un pirate peut créer un faux réseau au nom rassurant, ou espionner un réseau ouvert : c'est l'attaque de l'homme du milieu.",
            "Évite les sites sensibles (banque) sur un Wi-Fi public, vérifie le HTTPS, préfère le partage de connexion de ton téléphone ou un VPN.",
            "Exemple : « Starbucks_Free » et « Starbucks Free WiFi » : l'un des deux peut être celui d'un pirate."),

        new("spam", "le spam", new[] { "spam", "courrier indesirable", "pourriel" },
            "Le spam, ce sont les messages non désirés envoyés en masse : publicités, arnaques, ou pièces jointes piégées.",
            "Les pirates envoient des millions de messages : même si très peu de gens cliquent, ça leur rapporte. Beaucoup de virus arrivent ainsi par e-mail.",
            "N'ouvre pas les pièces jointes des messages inattendus, ne réponds pas, et signale-les comme spam.",
            "Exemple : un e-mail « Facture_impayée.zip » d'un inconnu : la pièce jointe contient un virus."),

        new("antivirus", "un antivirus", new[] { "antivirus", "aishield", "shieldy" },
            "Un antivirus, c'est le système immunitaire de l'ordinateur : il examine les fichiers pour repérer les programmes dangereux et les isoler.",
            "Notre antivirus utilise trois méthodes : les signatures (reconnaître les virus déjà connus), l'heuristique (chercher des indices suspects) " +
            "et l'intelligence artificielle (reconnaître des virus nouveaux par leurs « symptômes »). La protection en temps réel examine chaque nouveau fichier qui arrive.",
            "Laisse-le activé, lance de temps en temps une analyse complète, et lis ses alertes plutôt que de les fermer sans regarder.",
            "Exemple : tu télécharges un faux jeu ; avant même que tu l'ouvres, la protection en temps réel l'a repéré dans ton dossier Téléchargements."),

        new("ai", "l'intelligence artificielle de l'antivirus", new[] { "intelligence artificielle", " ia ", " ia?", "l'ia", "machine learning", "modele", "apprentissage", "lightgbm" },
            "L'intelligence artificielle de l'antivirus a appris en regardant des centaines de fichiers : des programmes normaux et de vrais virus.",
            "Pour chaque programme, elle mesure quelques caractéristiques (à quel point il est « mélangé », comment il est rangé, sa taille…) " +
            "et donne un score de 0 à 100 %. C'est comme un médecin qui a vu beaucoup de malades : il reconnaît une maladie à ses symptômes, " +
            "même chez un patient qu'il n'a jamais vu. Notre modèle (LightGBM) est un ensemble d'arbres de décision qui « votent » ensemble.",
            "L'IA peut se tromper (fausses alertes) : c'est pour ça que l'antivirus combine l'IA avec les signatures et l'heuristique, et ne supprime rien tout seul.",
            "Exemple : un nouveau virus que personne n'a encore répertorié peut quand même être repéré par l'IA parce qu'il ressemble à d'autres virus."),

        new("signature", "une signature", new[] { "signature", "signatures", "base de signatures" },
            "Une signature, c'est l'empreinte digitale d'un virus déjà connu.",
            "L'antivirus calcule l'empreinte (un code SHA-256) de chaque fichier et la compare à sa liste de virus connus. Si elles sont identiques, " +
            "c'est sûr à 100 % : c'est ce virus-là. Mais si le pirate change un seul octet, l'empreinte change : c'est pour ça qu'on a aussi l'IA et l'heuristique.",
            "Garde la base de signatures à jour pour reconnaître les virus les plus récents.",
            "Exemple : le fichier de test EICAR est reconnu par sa signature par tous les antivirus du monde."),

        new("heuristic", "l'heuristique", new[] { "heuristique", "indice", "indices" },
            "L'heuristique, c'est le travail de détective de l'antivirus : il cherche des indices suspects dans un fichier.",
            "Il regarde par exemple si le nom est déguisé (« photo.jpg.exe »), si le contenu est écrit en code secret, s'il contient l'ordre d'effacer les sauvegardes. " +
            "Un seul indice ne prouve rien, mais plusieurs ensemble deviennent inquiétants.",
            "Si l'heuristique signale un fichier que tu connais bien, c'est peut-être une fausse alerte : vérifie sa provenance.",
            "Exemple : « facture.pdf.exe » cumule deux indices (double extension et emplacement dans Téléchargements)."),

        new("quarantine", "la quarantaine", new[] { "quarantaine", "isoler", "isole" },
            "La quarantaine, c'est une cage fermée à clé pour les fichiers dangereux.",
            "Le fichier est déplacé dans un dossier spécial et chiffré : il ne peut plus se lancer ni rien faire. Mais il n'est pas détruit.",
            "Si c'était une erreur, tu peux le restaurer depuis la page « Quarantaine ». S'il est vraiment dangereux, tu peux le supprimer définitivement.",
            "Exemple : l'antivirus met en quarantaine un faux jeu ; plus tard tu vérifies qu'il était bien malveillant et tu le supprimes."),

        new("falsepositive", "un faux positif", new[] { "faux positif", "fausse alerte", "se trompe", "erreur de l'antivirus" },
            "Un faux positif, c'est quand l'antivirus se trompe et accuse un fichier innocent.",
            "Ça arrive surtout avec l'IA et l'heuristique, qui raisonnent par ressemblance : un installateur légitime très compressé peut ressembler à un virus caché.",
            "C'est pour ça que l'antivirus ne supprime rien tout seul. Si tu es sûr qu'un fichier vient d'une source officielle, tu peux l'ignorer ou le restaurer.",
            "Exemple : l'installateur de VS Code a été signalé comme suspect alors qu'il est parfaitement sain."),

        new("realtime", "la protection en temps réel", new[] { "temps reel", "protection en temps", "surveillance", "surveille" },
            "La protection en temps réel, c'est un gardien qui surveille en permanence certains dossiers.",
            "Chaque fois qu'un nouveau fichier arrive dans tes Téléchargements ou sur ton Bureau, il est examiné tout de suite, sans que tu aies besoin de lancer une analyse.",
            "Laisse-la activée : c'est elle qui attrape les virus au moment où ils arrivent.",
            "Exemple : tu télécharges une pièce jointe piégée ; quelques secondes plus tard, une alerte apparaît."),
    };


    // ------------------------------------------------------------------------------------------
    //  Base de connaissances extensible : Assistant\knowledge.json (copié à côté de l'exécutable)
    //  et, optionnellement, %LOCALAPPDATA%\AntivirusAI\knowledge.json pour ajouter ses propres sujets.
    //  Un sujet du fichier JSON remplace le sujet intégré de même clé.
    // ------------------------------------------------------------------------------------------

    private static readonly Lazy<Topic[]> AllTopics = new(LoadTopics);
    private static Topic[] Topics => AllTopics.Value;

    /// <summary>Nombre total de sujets connus (intégrés + fichier JSON).</summary>
    public static int TopicCount => Topics.Length;

    private sealed class KnowledgeFile
    {
        public List<KnowledgeTopic>? Topics { get; set; }
    }

    private sealed class KnowledgeTopic
    {
        public string? Key { get; set; }
        public string? Title { get; set; }
        public string? Category { get; set; }
        public List<string>? Keywords { get; set; }
        public string? What { get; set; }
        public string? How { get; set; }
        public string? Protect { get; set; }
        public string? Example { get; set; }
    }

    private static Topic[] LoadTopics()
    {
        var byKey = new Dictionary<string, Topic>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        foreach (var t in BuiltInTopics) { byKey[t.Key] = t; order.Add(t.Key); }

        var files = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Assistant", "knowledge.json"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AntivirusAI", "knowledge.json")
        };

        foreach (var file in files)
        {
            try
            {
                if (!File.Exists(file)) continue;
                var doc = JsonSerializer.Deserialize<KnowledgeFile>(
                    File.ReadAllText(file), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                foreach (var k in doc?.Topics ?? new List<KnowledgeTopic>())
                {
                    if (string.IsNullOrWhiteSpace(k.Key) || string.IsNullOrWhiteSpace(k.What) || k.Keywords is null || k.Keywords.Count == 0)
                        continue;

                    var keywords = k.Keywords
                        .Where(w => !string.IsNullOrWhiteSpace(w))
                        .Select(w =>
                        {
                            string n = Normalize(w);
                            // Mots très courts (« soc », « apt », « vpn ») : on exige un mot entier.
                            return n.Trim().Length <= 4 ? " " + n.Trim() + " " : n;
                        })
                        .ToArray();

                    var topic = new Topic(
                        k.Key!, k.Title ?? k.Key!, keywords, k.What!,
                        k.How ?? k.What!, k.Protect ?? GeneralAdvice(), k.Example ?? k.What!);

                    if (!byKey.ContainsKey(topic.Key)) order.Add(topic.Key);
                    byKey[topic.Key] = topic;
                }
            }
            catch
            {
                // Un fichier JSON mal formé ne doit jamais empêcher l'assistant de répondre : on garde le reste.
            }
        }

        return order.Select(key => byKey[key]).ToArray();
    }

    private static readonly string[] HowWords =
        { "comment il", "comment elle", "comment ca", "comment ce", "fonctionne", "fonctionnement", "comment marche", "ca marche", "il marche", "elle marche", "agit", "comment on fait", "pourquoi" };
    private static readonly string[] ProtectWords =
        { "proteger", "protege", "eviter", "evite", "defendre", "que faire", "quoi faire", "solution", "se debarrasser", "supprimer", "contrer", "prevenir" };
    private static readonly string[] ExampleWords =
        { "exemple", "concret", "cas reel" };
    private static readonly string[] FollowUpWords =
        { " il ", " elle ", " ca ", " ce ", " ils ", " le ", " la ", " les ", " lui ", "et ", "encore", "plus de details", "detaille", "explique" };

    /// <summary>
    /// Répond à une question libre. <paramref name="lastTopic"/> garde le sujet précédent pour comprendre
    /// les questions de suivi (« comment il fonctionne ? », « comment s'en protéger ? »).
    /// Renvoie false quand la question ne correspond à aucun sujet connu (la réponse explique alors honnêtement
    /// que Shieldy ne connaît pas ce sujet ; l'appelant peut tenter une IA générative locale).
    /// </summary>
    public static bool TryAnswer(string question, ref string? lastTopic, out string answer)
    {
        string q = " " + ForMatching(question) + " ";
        if (q.Trim().Length == 0)
        {
            answer = "Pose-moi une question, par exemple : « c'est quoi un virus ? »";
            return true;
        }

        if (Has(q, " bonjour ", " salut ", " hello ", " coucou ", " bonsoir ") && q.Trim().Length < 25)
        {
            answer = "Bonjour ! 😊 Tu veux que j'analyse un fichier, ou tu as une question sur les virus et la sécurité ?";
            return true;
        }
        if (Has(q, " merci ") && q.Trim().Length < 25)
        {
            answer = "Avec plaisir ! N'hésite pas si tu as d'autres questions. 🛡️";
            return true;
        }
        Aspect aspect = Has(q, ExampleWords) ? Aspect.Example
                      : Has(q, ProtectWords) ? Aspect.Protect
                      : Has(q, HowWords) ? Aspect.How
                      : Aspect.What;

        Topic? topic = FindTopic(q);

        // Question de suivi : pas de nouveau sujet, mais une question sur le précédent.
        if (topic is null && lastTopic is not null && (aspect != Aspect.What || Has(q, FollowUpWords)))
        {
            string previous = lastTopic;
            topic = Topics.FirstOrDefault(t => t.Key == previous);
        }

        if (topic is null && q.Trim().Length < 40 &&
            Has(q, " sujets ", " sujet ", " liste ", " que sais tu ", " tu connais quoi ", " de quoi tu parles ", " aide ", " help "))
        {
            answer = TopicList();
            return true;
        }

        if (topic is null)
        {
            if (aspect == Aspect.Protect)
            {
                answer = GeneralAdvice();
                return true;
            }

            answer = "Je ne connais pas encore ce sujet, et je préfère ne pas inventer de réponse. 🤔\n\n" +
                     $"Je connais {TopicCount} sujets de cybersécurité. Tape « sujets » pour voir la liste, ou essaie par exemple : " +
                     "« c'est quoi le phishing ? », « c'est quoi un rootkit ? », « c'est quoi WannaCry ? », « comment marche le chiffrement ? ».";
            return false;
        }

        lastTopic = topic.Key;
        string body = aspect switch
        {
            Aspect.How => topic.How,
            Aspect.Protect => topic.Protect,
            Aspect.Example => topic.Example,
            _ => topic.What
        };

        string next = aspect switch
        {
            Aspect.What => "\n\n💬 Tu peux me demander : « comment il fonctionne ? », « comment s'en protéger ? » ou « un exemple ? ».",
            Aspect.How => "\n\n💬 Tu veux savoir comment t'en protéger, ou avoir un exemple ?",
            Aspect.Protect => "\n\n💬 Tu veux un exemple concret ?",
            _ => ""
        };

        string intro = aspect switch
        {
            Aspect.How => $"Comment fonctionne {topic.Title} :\n",
            Aspect.Protect => $"Comment se protéger contre {topic.Title} :\n",
            Aspect.Example => $"Un exemple pour {topic.Title} :\n",
            _ => ""
        };

        answer = intro + body + next;
        return true;
    }

    /// <summary>Réponse avec contexte de conversation (sans IA générative).</summary>
    public static string Answer(string question, ref string? lastTopic)
    {
        TryAnswer(question, ref lastTopic, out string answer);
        return answer;
    }

    /// <summary>Réponse sans contexte de conversation.</summary>
    public static string Answer(string question)
    {
        string? none = null;
        return Answer(question, ref none);
    }

    private static string TopicList()
    {
        var titles = Topics.Select(t => t.Title).ToList();
        return $"Je connais {titles.Count} sujets. En voici la liste :\n\n" + string.Join(" · ", titles) +
               "\n\nPose-moi une question sur l'un d'eux, par exemple « c'est quoi " + titles[Math.Min(5, titles.Count - 1)] + " ? ».";
    }

    private static Topic? FindTopic(string q)
    {
        Topic? best = null;
        int bestScore = 0;
        foreach (var t in Topics)
        {
            // Une expression longue reconnue compte davantage qu'un mot court (« homme du milieu » > « virus »).
            int score = t.Keywords.Where(k => q.Contains(k)).Sum(k => k.Trim().Length);
            if (score > bestScore)
            {
                bestScore = score;
                best = t;
            }
        }
        return best;
    }

    private static string GeneralAdvice() =>
        "Mes conseils pour te protéger :\n" +
        "• Télécharge les programmes seulement sur les sites officiels.\n" +
        "• Méfie-toi des pièces jointes et des liens inattendus, même venant d'amis.\n" +
        "• Ne clique pas sur les messages qui font peur ou promettent des cadeaux.\n" +
        "• Fais les mises à jour de Windows et de tes applications.\n" +
        "• Utilise des mots de passe longs et différents, avec la double authentification.\n" +
        "• Garde une copie de tes fichiers importants sur un disque débranché.\n" +
        "• Attention aux fichiers « .pdf.exe » ou « .jpg.exe » : ce sont des déguisements.\n\n" +
        "Et si l'antivirus trouve un fichier dangereux : ne l'ouvre pas, mets-le en quarantaine, puis lance une analyse complète.";

    private static bool Has(string q, params string[] keys) => keys.Any(k => q.Contains(k));

    /// <summary>Normalise une question pour la recherche : sans accents, ponctuation remplacée par des espaces.</summary>
    public static string ForMatching(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in Normalize(s))
        {
            sb.Append(char.IsLetterOrDigit(c) || c == '\'' || c == '-' || c == '.' ? c : ' ');
        }
        // Le point final d'une phrase devient un espace (mais « pdf.exe » reste intact).
        string text = sb.ToString().Replace(". ", " ").TrimEnd('.');
        return System.Text.RegularExpressions.Regex.Replace(text, @"\s+", " ").Trim();
    }

    /// <summary>Minuscules, sans accents, apostrophes unifiées : « Qu'est-ce qu'un Rançongiciel » → « qu'est-ce qu'un rancongiciel ».</summary>
    private static string Normalize(string s)
    {
        string d = s.Trim().ToLowerInvariant().Replace('’', '\'').Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder(d.Length);
        foreach (char c in d)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark) sb.Append(c);
        }
        return sb.ToString().Normalize(NormalizationForm.FormC);
    }
}
