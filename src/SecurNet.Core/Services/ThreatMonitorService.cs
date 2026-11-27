using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecurNet.Core.Models;

namespace SecurNet.Core.Services;

/// <summary>
/// Сервис мониторинга угроз, управления инцидентами, аудита и резервного копирования SecurNet (версия 1.1.0).
/// </summary>
public class ThreatMonitorService
{
    private readonly List<NetworkNode> _nodes = new();
    private readonly List<SecurityIncident> _incidents = new();
    private readonly List<FirewallRule> _rules = new();
    private readonly List<AuditLogEntry> _auditLogs = new();
    private readonly List<BackupSnapshot> _backups = new();
    private int _incidentSeq;
    private int _ruleSeq;
    private int _auditSeq;
    private int _backupSeq;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public ThreatMonitorService()
    {
        SeedInitialData();
        CreateBackup("system-init");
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
        _incidentSeq = _incidents.Count;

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
        _ruleSeq = _rules.Count;

        AddAudit("system", "SYSTEM_BOOT", "SECURNET-CORE", "Инициализирована версия v1.1.0 с модулем аудита и резервного копирования.", true);
    }

    public IReadOnlyList<NetworkNode> GetNodes() => _nodes.AsReadOnly();

    public IReadOnlyList<SecurityIncident> GetIncidents(ThreatSeverity? severity = null, IncidentStatus? status = null, string? search = null)
    {
        IEnumerable<SecurityIncident> query = _incidents;
        if (severity.HasValue) query = query.Where(i => i.Severity == severity.Value);
        if (status.HasValue) query = query.Where(i => i.Status == status.Value);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            query = query.Where(i =>
                i.Title.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                i.SourceIp.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                i.Category.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                i.Id.Contains(term, StringComparison.OrdinalIgnoreCase));
        }
        return query.OrderByDescending(i => i.DetectedAtUtc).ToList().AsReadOnly();
    }

    public IReadOnlyList<FirewallRule> GetFirewallRules() => _rules.AsReadOnly();

    public IReadOnlyList<AuditLogEntry> GetAuditLogs() =>
        _auditLogs.OrderByDescending(a => a.TimestampUtc).ToList().AsReadOnly();

    public IReadOnlyList<BackupSnapshot> GetBackups() =>
        _backups.OrderByDescending(b => b.CreatedAtUtc).ToList().AsReadOnly();

    public (SecurityIncident? Incident, List<string> Errors) CreateIncident(SecurityIncident incident, string actor = "SOC Operator")
    {
        var errors = SecurityValidator.ValidateIncident(incident, _nodes.Select(n => n.Id));
        if (errors.Count > 0)
        {
            AddAudit(actor, "INCIDENT_REJECTED", incident.TargetNodeId, string.Join(" ", errors), false);
            return (null, errors);
        }

        _incidentSeq++;
        incident.Id = $"INC-2026-{_incidentSeq:D3}";
        incident.DetectedAtUtc = DateTime.UtcNow;
        incident.Status = IncidentStatus.Open;
        _incidents.Add(incident);
        RecalculateNodeRisk(incident.TargetNodeId);
        AddAudit(actor, "INCIDENT_CREATED", incident.Id, $"Зарегистрирован инцидент ({incident.Severity}) от {incident.SourceIp}.", true);
        return (incident, errors);
    }

    public bool UpdateIncidentStatus(string id, IncidentStatus status, string actor = "SOC Operator")
    {
        var item = _incidents.FirstOrDefault(i => i.Id == id);
        if (item == null) return false;
        item.Status = status;
        if (status == IncidentStatus.Closed || status == IncidentStatus.Mitigated)
        {
            item.ResolvedAtUtc = DateTime.UtcNow;
        }
        RecalculateNodeRisk(item.TargetNodeId);
        AddAudit(actor, "INCIDENT_STATUS_CHANGED", id, $"Статус изменён на {status}.", true);
        return true;
    }

    public (FirewallRule? Rule, List<string> Errors) AddFirewallRule(FirewallRule rule, string actor = "SOC Operator")
    {
        var errors = SecurityValidator.ValidateFirewallRule(rule);
        if (errors.Count > 0)
        {
            AddAudit(actor, "FIREWALL_RULE_REJECTED", rule.Name, string.Join(" ", errors), false);
            return (null, errors);
        }

        _ruleSeq++;
        rule.Id = $"FW-{_ruleSeq:D2}";
        rule.Protocol = rule.Protocol.ToUpperInvariant();
        rule.Action = rule.Action.ToUpperInvariant();
        _rules.Add(rule);
        AddAudit(actor, "FIREWALL_RULE_ADDED", rule.Id, $"{rule.Action} {rule.SourceCidr} -> {rule.DestinationPort}/{rule.Protocol}", true);
        return (rule, errors);
    }

    public string ExportIncidentsCsv(ThreatSeverity? severity = null, IncidentStatus? status = null)
    {
        var items = GetIncidents(severity, status);
        var sb = new StringBuilder();
        sb.AppendLine("Id;Title;Category;SourceIp;TargetNodeId;Severity;Status;DetectedAtUtc");
        foreach (var item in items)
        {
            var safeTitle = item.Title.Replace(";", ",");
            sb.AppendLine($"{item.Id};{safeTitle};{item.Category};{item.SourceIp};{item.TargetNodeId};{item.Severity};{item.Status};{item.DetectedAtUtc:O}");
        }
        AddAudit("SOC Operator", "REPORT_EXPORTED", "CSV", $"Экспортировано записей: {items.Count}.", true);
        return sb.ToString();
    }

    public BackupSnapshot CreateBackup(string actor = "SOC Operator")
    {
        _backupSeq++;
        var state = new SystemStateSnapshot
        {
            Nodes = _nodes.Select(CloneNode).ToList(),
            Incidents = _incidents.Select(CloneIncident).ToList(),
            Rules = _rules.Select(CloneRule).ToList()
        };
        var payload = JsonSerializer.Serialize(state, JsonOptions);
        var checksum = ComputeSha256(payload);
        var snapshot = new BackupSnapshot
        {
            Id = $"BKP-{DateTime.UtcNow:yyyyMMdd}-{_backupSeq:D3}",
            CreatedAtUtc = DateTime.UtcNow,
            CreatedBy = actor,
            PayloadJson = payload,
            Sha256Checksum = checksum,
            IncidentsCount = state.Incidents.Count,
            RulesCount = state.Rules.Count,
            IntegrityVerified = true
        };
        _backups.Add(snapshot);
        AddAudit(actor, "BACKUP_CREATED", snapshot.Id, $"Создан снапшот SHA-256: {checksum[..16]}...", true);
        return snapshot;
    }

    public (bool Found, bool Valid, string? ExpectedHash, string? ActualHash) VerifyBackup(string backupId)
    {
        var snapshot = _backups.FirstOrDefault(b => b.Id == backupId);
        if (snapshot == null) return (false, false, null, null);

        var actual = ComputeSha256(snapshot.PayloadJson);
        var valid = string.Equals(actual, snapshot.Sha256Checksum, StringComparison.OrdinalIgnoreCase);
        snapshot.IntegrityVerified = valid;
        AddAudit("SOC Operator", "BACKUP_VERIFIED", backupId, valid ? "Контрольная сумма SHA-256 подтверждена." : "ОШИБКА: нарушение целостности снапшота!", valid);
        return (true, valid, snapshot.Sha256Checksum, actual);
    }

    public (bool Success, string Message) RestoreBackup(string backupId, string actor = "SOC Operator")
    {
        var snapshot = _backups.FirstOrDefault(b => b.Id == backupId);
        if (snapshot == null) return (false, "Резервная копия не найдена.");

        var actual = ComputeSha256(snapshot.PayloadJson);
        if (!string.Equals(actual, snapshot.Sha256Checksum, StringComparison.OrdinalIgnoreCase))
        {
            snapshot.IntegrityVerified = false;
            AddAudit(actor, "BACKUP_RESTORE_ABORTED", backupId, "Восстановление отклонено из-за несовпадения SHA-256.", false);
            return (false, "Нарушена целостность контрольной суммы SHA-256.");
        }

        var state = JsonSerializer.Deserialize<SystemStateSnapshot>(snapshot.PayloadJson, JsonOptions);
        if (state == null) return (false, "Ошибка десериализации резервной копии.");

        _nodes.Clear();
        _nodes.AddRange(state.Nodes.Select(CloneNode));
        _incidents.Clear();
        _incidents.AddRange(state.Incidents.Select(CloneIncident));
        _rules.Clear();
        _rules.AddRange(state.Rules.Select(CloneRule));
        _incidentSeq = Math.Max(_incidentSeq, _incidents.Count);
        _ruleSeq = Math.Max(_ruleSeq, _rules.Count);

        AddAudit(actor, "BACKUP_RESTORED", backupId, $"Состояние системы восстановлено ({_incidents.Count} инц., {_rules.Count} правил).", true);
        return (true, "Состояние информационной системы успешно восстановлено.");
    }

    public object GetDashboardSummary()
    {
        return new
        {
            version = "1.1.0",
            totalNodes = _nodes.Count,
            warningNodes = _nodes.Count(n => n.Status != "Online"),
            openIncidents = _incidents.Count(i => i.Status == IncidentStatus.Open || i.Status == IncidentStatus.Investigating),
            criticalIncidents = _incidents.Count(i => i.Severity == ThreatSeverity.Critical && i.Status != IncidentStatus.Closed),
            activeRules = _rules.Count(r => r.Enabled),
            auditEntries = _auditLogs.Count,
            backupsCount = _backups.Count,
            averageRiskScore = _nodes.Count == 0 ? 0.0 : Math.Round(_nodes.Average(n => n.RiskScore), 2)
        };
    }

    private void RecalculateNodeRisk(string nodeId)
    {
        var node = _nodes.FirstOrDefault(n => n.Id == nodeId);
        if (node == null) return;
        var activeForNode = _incidents.Where(i => i.TargetNodeId == nodeId && i.Status != IncidentStatus.Closed && i.Status != IncidentStatus.Mitigated).ToList();
        var baseRisk = 1.5 + node.OpenPortsCount * 0.3;
        var incidentPenalty = activeForNode.Sum(i => (int)i.Severity * 1.1);
        node.RiskScore = Math.Min(10.0, Math.Round(baseRisk + incidentPenalty, 1));
        node.Status = node.RiskScore >= 6.0 ? "Warning" : "Online";
    }

    private void AddAudit(string actor, string action, string targetId, string details, bool success)
    {
        _auditSeq++;
        _auditLogs.Add(new AuditLogEntry
        {
            Id = $"AUD-{_auditSeq:D4}",
            TimestampUtc = DateTime.UtcNow,
            Actor = actor,
            Action = action,
            TargetId = targetId,
            Details = details,
            Success = success
        });
    }

    private static string ComputeSha256(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes);
    }

    private static NetworkNode CloneNode(NetworkNode n) => new()
    {
        Id = n.Id, Hostname = n.Hostname, IpAddress = n.IpAddress, Role = n.Role,
        Status = n.Status, CpuLoadPercent = n.CpuLoadPercent, OpenPortsCount = n.OpenPortsCount,
        RiskScore = n.RiskScore, LastSeenUtc = n.LastSeenUtc
    };

    private static SecurityIncident CloneIncident(SecurityIncident i) => new()
    {
        Id = i.Id, Title = i.Title, Category = i.Category, SourceIp = i.SourceIp,
        TargetNodeId = i.TargetNodeId, Severity = i.Severity, Status = i.Status,
        Description = i.Description, DetectedAtUtc = i.DetectedAtUtc,
        ResolvedAtUtc = i.ResolvedAtUtc, AssignedAnalyst = i.AssignedAnalyst
    };

    private static FirewallRule CloneRule(FirewallRule r) => new()
    {
        Id = r.Id, Name = r.Name, SourceCidr = r.SourceCidr, DestinationPort = r.DestinationPort,
        Protocol = r.Protocol, Action = r.Action, Enabled = r.Enabled
    };
}
