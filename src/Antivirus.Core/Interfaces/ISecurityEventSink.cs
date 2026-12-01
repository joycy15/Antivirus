using Antivirus.Core.Models;

namespace Antivirus.Core.Interfaces;

/// <summary>
/// Point d'entrée unique des événements de sécurité.
/// Chaque module (signatures, IA, protection) appelle <see cref="Publish"/> ;
/// l'implémentation réelle (journal SQLite du miniSOC) est écrite dans Antivirus.Services.
/// </summary>
public interface ISecurityEventSink
{
    void Publish(SecurityEvent securityEvent);
}
