using System.Net;
using System.Text.RegularExpressions;
using SecurNet.Core.Models;

namespace SecurNet.Core.Services;

/// <summary>
/// Валидатор входных данных безопасности для предотвращения некорректных конфигураций и инъекций.
/// </summary>
public static class SecurityValidator
{
    private static readonly Regex SafeTextRegex = new(@"^[\p{L}\p{N}\s.,_:;()/#-]+$", RegexOptions.Compiled);
    private static readonly HashSet<string> AllowedProtocols = new(StringComparer.OrdinalIgnoreCase) { "TCP", "UDP", "ICMP" };
    private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase) { "ALLOW", "DENY" };

    public static bool IsValidIpv4(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        return IPAddress.TryParse(ip.Trim(), out var parsed)
               && parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
    }

    public static bool IsValidCidr(string? cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr)) return false;
        var parts = cidr.Trim().Split('/');
        if (parts.Length != 2) return false;
        if (!IsValidIpv4(parts[0])) return false;
        return int.TryParse(parts[1], out var prefix) && prefix >= 0 && prefix <= 32;
    }

    public static List<string> ValidateIncident(SecurityIncident incident, IEnumerable<string> knownNodeIds)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(incident.Title) || incident.Title.Length < 4 || incident.Title.Length > 180)
            errors.Add("Заголовок инцидента должен содержать от 4 до 180 символов.");
        else if (!SafeTextRegex.IsMatch(incident.Title))
            errors.Add("Заголовок инцидента содержит недопустимые символы.");

        if (string.IsNullOrWhiteSpace(incident.Category))
            errors.Add("Не указана категория инцидента.");

        if (!IsValidIpv4(incident.SourceIp))
            errors.Add("Некорректный IPv4-адрес источника.");

        if (!knownNodeIds.Contains(incident.TargetNodeId))
            errors.Add($"Целевой узел '{incident.TargetNodeId}' не найден в реестре инфраструктуры.");

        if (!Enum.IsDefined(typeof(ThreatSeverity), incident.Severity))
            errors.Add("Недопустимый уровень критичности угрозы.");

        return errors;
    }

    public static List<string> ValidateFirewallRule(FirewallRule rule)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(rule.Name) || rule.Name.Length < 3)
            errors.Add("Наименование правила МЭ должно содержать минимум 3 символа.");

        if (!IsValidCidr(rule.SourceCidr))
            errors.Add("Поле подсети должно быть задано в корректной нотации CIDR (например, 10.10.1.0/24).");

        if (rule.DestinationPort < 1 || rule.DestinationPort > 65535)
            errors.Add("Порт назначения должен находиться в диапазоне от 1 до 65535.");

        if (!AllowedProtocols.Contains(rule.Protocol))
            errors.Add("Протокол должен быть TCP, UDP или ICMP.");

        if (!AllowedActions.Contains(rule.Action))
            errors.Add("Действие правила должно быть ALLOW или DENY.");

        return errors;
    }
}
