using Antivirus.Core;

namespace Antivirus.UI.Services;

/// <summary>
/// Relais d'événements de sécurité. Les moteurs (Signatures, Protection) ont besoin d'un
/// <see cref="ISecurityEventSink"/> à leur construction, alors que le collecteur du miniSOC (Dev 5)
/// n'existe qu'une fois le conteneur de services créé (et celui-ci a besoin des moteurs).
/// Ce relais casse ce cercle : on le donne aux moteurs, puis on branche <see cref="Target"/>.
/// </summary>
public sealed class ForwardingEventSink : ISecurityEventSink
{
    private volatile ISecurityEventSink? _target;

    public ISecurityEventSink? Target
    {
        get => _target;
        set => _target = value;
    }

    public void Emit(SecurityEvent securityEvent) => _target?.Emit(securityEvent);
}
