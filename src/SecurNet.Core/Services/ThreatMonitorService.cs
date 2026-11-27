using SecurNet.Core.Models;

namespace SecurNet.Core.Services;

/// <summary>
/// Базовый сервис мониторинга угроз и управления инцидентами ИС SecurNet (версия 1.0).
/// </summary>
public class ThreatMonitorService
{
    private readonly List<NetworkNode> _nodes = new();
    private readonly List<SecurityIncident> _incidents = new();
    private readonly List<FirewallRule> _rules = new();

    public ThreatMonitorService()
    {
        SeedInitialData();
    }

    private void SeedInitialData()
    {
        _nodes.AddRange(new[]
        {
            new NetworkNode
            {
                Id = "NODE-01",
                Hostname = "gw-perimeter-01.securnet.local",
                IpAddress = "10.10.0.1",
                Role = "Шлюз периметра / NGFW",
                Status = "Online",
                CpuLoadPercent = 34,
                OpenPortsCount = 3,
                RiskScore = 2.4
            },
            new NetworkNode
            {
                Id = "NODE-02",
                Hostname = "db-core-01.securnet.local",
                IpAddress = "10.10.2.15",
                Role = "СУБД событий ИБ",
                Status = "Online",
                CpuLoadPercent = 62,
                OpenPortsCount = 2,
                RiskScore = 4.1
            },
            new NetworkNode
            {
                Id = "NODE-03",
                Hostname = "app-portal-01.securnet.local",
                IpAddress = "10.10.1.24",
                Role = "Веб-портал и API-шлюз",
                Status = "Warning",
                CpuLoadPercent = 78,
                OpenPortsCount = 5,
                RiskScore = 6.8
            },
            new NetworkNode
            {
                Id = "NODE-04",
                Hostname = "dc-ad-01.securnet.local",
                IpAddress = "10.10.0.10",
                Role = "Контроллер домена / IAM",
                Status = "Online",
                CpuLoadPercent = 41,
                OpenPortsCount = 7,
                RiskScore = 5.2
            }
        });

        _incidents.AddRange(new[]
        {
            new SecurityIncident
            {
                Id = "INC-2026-001",
                Title = "Множественные неудачные попытки SSH-аутентификации",
                Category = "Brute Force",
                SourceIp = "185.220.101.42",
                TargetNodeId = "NODE-01",
                Severity = ThreatSeverity.High,
                Status = IncidentStatus.Investigating,
                Description = "Зафиксировано 148 попыток подбора учётных данных за 3 минуты.",
                DetectedAtUtc = DateTime.UtcNow.AddHours(-2)
            },
            new SecurityIncident
            {
                Id = "INC-2026-002",
                Title = "Подозрительная SQL-конструкция в параметре запроса",
                Category = "SQL Injection Probe",
                SourceIp = "91.132.147.88",
                TargetNodeId = "NODE-03",
                Severity = ThreatSeverity.Critical,
                Status = IncidentStatus.Open,
                Description = "WAF обнаружил попытку инъекции UNION SELECT на эндпоинте /api/reports.",
                DetectedAtUtc = DateTime.UtcNow.AddMinutes(-45)
            },
            new SecurityIncident
            {
                Id = "INC-2026-003",
                Title = "Аномальное сканирование портов внутренней подсети",
                Category = "Port Scan",
                SourceIp = "10.10.1.99",
                TargetNodeId = "NODE-04",
                Severity = ThreatSeverity.Medium,
                Status = IncidentStatus.Mitigated,
                Description = "Сканирование диапазона TCP 20–1024 с неавторизованного хоста.",
                DetectedAtUtc = DateTime.UtcNow.AddHours(-5),
                ResolvedAtUtc = DateTime.UtcNow.AddHours(-4)
            }
        });

        _rules.AddRange(new[]
        {
            new FirewallRule
            {
                Id = "FW-01",
                Name = "Блокировка известного Tor Exit Node",
                SourceCidr = "185.220.101.0/24",
                DestinationPort = 22,
                Protocol = "TCP",
                Action = "DENY",
                Enabled = true
            },
            new FirewallRule
            {
                Id = "FW-02",
                Name = "Ограничение доступа к порту СУБД",
                SourceCidr = "10.10.1.0/24",
                DestinationPort = 5432,
                Protocol = "TCP",
                Action = "ALLOW",
                Enabled = true
            }
        });
    }

    public IReadOnlyList<NetworkNode> GetNodes() => _nodes.AsReadOnly();

    public IReadOnlyList<SecurityIncident> GetIncidents() =>
        _incidents.OrderByDescending(i => i.DetectedAtUtc).ToList().AsReadOnly();

    public IReadOnlyList<FirewallRule> GetFirewallRules() => _rules.AsReadOnly();

    public SecurityIncident CreateIncident(SecurityIncident incident)
    {
        incident.Id = $"INC-2026-{_incidents.Count + 1:D3}";
        incident.DetectedAtUtc = DateTime.UtcNow;
        incident.Status = IncidentStatus.Open;
        _incidents.Add(incident);
        return incident;
    }

    public bool UpdateIncidentStatus(string id, IncidentStatus status)
    {
        var item = _incidents.FirstOrDefault(i => i.Id == id);
        if (item == null) return false;
        item.Status = status;
        if (status == IncidentStatus.Closed || status == IncidentStatus.Mitigated)
        {
            item.ResolvedAtUtc = DateTime.UtcNow;
        }
        return true;
    }

    public FirewallRule AddFirewallRule(FirewallRule rule)
    {
        rule.Id = $"FW-{_rules.Count + 1:D2}";
        _rules.Add(rule);
        return rule;
    }

    public object GetDashboardSummary()
    {
        return new
        {
            version = "1.0.0",
            totalNodes = _nodes.Count,
            warningNodes = _nodes.Count(n => n.Status != "Online"),
            openIncidents = _incidents.Count(i => i.Status == IncidentStatus.Open || i.Status == IncidentStatus.Investigating),
            criticalIncidents = _incidents.Count(i => i.Severity == ThreatSeverity.Critical && i.Status != IncidentStatus.Closed),
            activeRules = _rules.Count(r => r.Enabled),
            averageRiskScore = Math.Round(_nodes.Average(n => n.RiskScore), 2)
        };
    }
}
