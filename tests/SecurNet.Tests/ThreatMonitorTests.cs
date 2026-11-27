using SecurNet.Core.Models;
using SecurNet.Core.Services;

namespace SecurNet.Tests;

public class ThreatMonitorTests
{
    [Fact]
    public void TC01_CreateIncident_ValidInput_AssignsIdAndLogsAudit()
    {
        var svc = new ThreatMonitorService();
        var (incident, errors) = svc.CreateIncident(new SecurityIncident
        {
            Title = "Попытка несанкционированного доступа к API",
            Category = "Unauthorized Access",
            SourceIp = "192.168.50.14",
            TargetNodeId = "NODE-03",
            Severity = ThreatSeverity.High
        });

        Assert.Empty(errors);
        Assert.NotNull(incident);
        Assert.StartsWith("INC-2026-", incident!.Id);
        Assert.Contains(svc.GetAuditLogs(), a => a.Action == "INCIDENT_CREATED" && a.TargetId == incident.Id && a.Success);
    }

    [Fact]
    public void TC02_CreateIncident_InvalidIpAndUnknownNode_RejectsWithValidationErrors()
    {
        var svc = new ThreatMonitorService();
        var (incident, errors) = svc.CreateIncident(new SecurityIncident
        {
            Title = "<script>alert(1)</script>",
            Category = "XSS",
            SourceIp = "999.999.1.1",
            TargetNodeId = "NODE-999",
            Severity = ThreatSeverity.Critical
        });

        Assert.Null(incident);
        Assert.True(errors.Count >= 3);
        Assert.Contains(svc.GetAuditLogs(), a => a.Action == "INCIDENT_REJECTED" && !a.Success);
    }

    [Fact]
    public void TC03_FilterIncidents_BySeverityAndSearch_ReturnsExpectedSubset()
    {
        var svc = new ThreatMonitorService();
        var critical = svc.GetIncidents(severity: ThreatSeverity.Critical);
        Assert.Single(critical);
        Assert.Equal("INC-2026-002", critical[0].Id);

        var search = svc.GetIncidents(search: "SSH");
        Assert.Single(search);
        Assert.Equal("INC-2026-001", search[0].Id);
    }

    [Fact]
    public void TC04_UpdateIncidentStatus_Mitigated_RecalculatesNodeRiskScore()
    {
        var svc = new ThreatMonitorService();
        var beforeRisk = svc.GetNodes().First(n => n.Id == "NODE-03").RiskScore;

        var ok = svc.UpdateIncidentStatus("INC-2026-002", IncidentStatus.Mitigated);
        var afterRisk = svc.GetNodes().First(n => n.Id == "NODE-03").RiskScore;

        Assert.True(ok);
        Assert.True(afterRisk < beforeRisk);
    }

    [Fact]
    public void TC05_AddFirewallRule_InvalidPortAndCidr_RejectsRule()
    {
        var svc = new ThreatMonitorService();
        var (rule, errors) = svc.AddFirewallRule(new FirewallRule
        {
            Name = "Broken rule",
            SourceCidr = "10.0.0.1/45",
            DestinationPort = 70000,
            Protocol = "FTP",
            Action = "DROP"
        });

        Assert.Null(rule);
        Assert.Equal(4, errors.Count);
    }

    [Fact]
    public void TC06_AddFirewallRule_ValidRule_AddsNormalizedRule()
    {
        var svc = new ThreatMonitorService();
        var (rule, errors) = svc.AddFirewallRule(new FirewallRule
        {
            Name = "Блокировка подозрительной подсети",
            SourceCidr = "45.155.205.0/24",
            DestinationPort = 443,
            Protocol = "tcp",
            Action = "deny"
        });

        Assert.Empty(errors);
        Assert.NotNull(rule);
        Assert.Equal("TCP", rule!.Protocol);
        Assert.Equal("DENY", rule.Action);
    }

    [Fact]
    public void TC07_BackupVerifyAndRestore_RestoresInitialStateAfterMutation()
    {
        var svc = new ThreatMonitorService();
        var initialBackup = svc.CreateBackup("test-operator");
        var verify = svc.VerifyBackup(initialBackup.Id);
        Assert.True(verify.Found && verify.Valid);

        svc.CreateIncident(new SecurityIncident
        {
            Title = "Временный тестовый инцидент",
            Category = "Test",
            SourceIp = "172.16.0.5",
            TargetNodeId = "NODE-01",
            Severity = ThreatSeverity.Low
        });
        Assert.Equal(4, svc.GetIncidents().Count);

        var restore = svc.RestoreBackup(initialBackup.Id, "test-operator");
        Assert.True(restore.Success);
        Assert.Equal(3, svc.GetIncidents().Count);
    }

    [Fact]
    public void TC08_ExportIncidentsCsv_ProducesValidCsvHeaderAndRows()
    {
        var svc = new ThreatMonitorService();
        var csv = svc.ExportIncidentsCsv();
        var lines = csv.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        Assert.StartsWith("Id;Title;Category;", lines[0]);
        Assert.Equal(4, lines.Length);
    }
}
