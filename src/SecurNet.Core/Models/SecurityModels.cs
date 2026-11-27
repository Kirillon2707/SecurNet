namespace SecurNet.Core.Models;

/// <summary>
/// Уровень критичности события или инцидента информационной безопасности.
/// </summary>
public enum ThreatSeverity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

/// <summary>
/// Статус обработки инцидента безопасности.
/// </summary>
public enum IncidentStatus
{
    Open = 1,
    Investigating = 2,
    Mitigated = 3,
    Closed = 4
}

/// <summary>
/// Модель сетевого узла под наблюдением SecurNet.
/// </summary>
public class NetworkNode
{
    public string Id { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Status { get; set; } = "Online";
    public int CpuLoadPercent { get; set; }
    public int OpenPortsCount { get; set; }
    public double RiskScore { get; set; }
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Модель инцидента информационной безопасности.
/// </summary>
public class SecurityIncident
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string SourceIp { get; set; } = string.Empty;
    public string TargetNodeId { get; set; } = string.Empty;
    public ThreatSeverity Severity { get; set; }
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    public string Description { get; set; } = string.Empty;
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ResolvedAtUtc { get; set; }
    public string AssignedAnalyst { get; set; } = "Дежурный аналитик SOC";
}

/// <summary>
/// Правило межсетевого экрана / политики фильтрации трафика.
/// </summary>
public class FirewallRule
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string SourceCidr { get; set; } = string.Empty;
    public int DestinationPort { get; set; }
    public string Protocol { get; set; } = "TCP";
    public string Action { get; set; } = "DENY";
    public bool Enabled { get; set; } = true;
}

/// <summary>
/// Запись журнала аудита действий операторов и системных событий (введено в v1.1.0).
/// </summary>
public class AuditLogEntry
{
    public string Id { get; set; } = string.Empty;
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Actor { get; set; } = "system";
    public string Action { get; set; } = string.Empty;
    public string TargetId { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public bool Success { get; set; } = true;
}

/// <summary>
/// Резервная копия состояния ИС SecurNet с контрольной суммой SHA-256 (введено в v1.1.0).
/// </summary>
public class BackupSnapshot
{
    public string Id { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public string CreatedBy { get; set; } = "SOC Operator";
    public string PayloadJson { get; set; } = string.Empty;
    public string Sha256Checksum { get; set; } = string.Empty;
    public int IncidentsCount { get; set; }
    public int RulesCount { get; set; }
    public bool IntegrityVerified { get; set; }
}

/// <summary>
/// Снимок состояния хранилища для сериализации в резервную копию.
/// </summary>
public class SystemStateSnapshot
{
    public List<NetworkNode> Nodes { get; set; } = new();
    public List<SecurityIncident> Incidents { get; set; } = new();
    public List<FirewallRule> Rules { get; set; } = new();
}
