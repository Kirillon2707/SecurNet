using System.Text;
using SecurNet.Core.Models;
using SecurNet.Core.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<ThreatMonitorService>();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/summary", (ThreatMonitorService svc) => Results.Ok(svc.GetDashboardSummary()));
app.MapGet("/api/nodes", (ThreatMonitorService svc) => Results.Ok(svc.GetNodes()));

app.MapGet("/api/incidents", (ThreatSeverity? severity, IncidentStatus? status, string? search, ThreatMonitorService svc) =>
    Results.Ok(svc.GetIncidents(severity, status, search)));

app.MapGet("/api/incidents/export", (ThreatSeverity? severity, IncidentStatus? status, ThreatMonitorService svc) =>
{
    var csv = svc.ExportIncidentsCsv(severity, status);
    return Results.File(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(csv)).ToArray(),
        "text/csv; charset=utf-8", "securnet-incidents-report.csv");
});

app.MapPost("/api/incidents", (SecurityIncident incident, ThreatMonitorService svc) =>
{
    var (created, errors) = svc.CreateIncident(incident);
    if (errors.Count > 0 || created == null)
    {
        return Results.BadRequest(new { errors });
    }
    return Results.Created($"/api/incidents/{created.Id}", created);
});

app.MapPatch("/api/incidents/{id}/status", (string id, IncidentStatus status, ThreatMonitorService svc) =>
    svc.UpdateIncidentStatus(id, status) ? Results.Ok() : Results.NotFound());

app.MapGet("/api/firewall", (ThreatMonitorService svc) => Results.Ok(svc.GetFirewallRules()));

app.MapPost("/api/firewall", (FirewallRule rule, ThreatMonitorService svc) =>
{
    var (added, errors) = svc.AddFirewallRule(rule);
    if (errors.Count > 0 || added == null)
    {
        return Results.BadRequest(new { errors });
    }
    return Results.Created($"/api/firewall/{added.Id}", added);
});

app.MapGet("/api/audit", (ThreatMonitorService svc) => Results.Ok(svc.GetAuditLogs()));
app.MapGet("/api/backups", (ThreatMonitorService svc) => Results.Ok(svc.GetBackups()));

app.MapPost("/api/backups", (ThreatMonitorService svc) =>
{
    var bkp = svc.CreateBackup();
    return Results.Created($"/api/backups/{bkp.Id}", bkp);
});

app.MapPost("/api/backups/{id}/verify", (string id, ThreatMonitorService svc) =>
{
    var res = svc.VerifyBackup(id);
    if (!res.Found) return Results.NotFound();
    return Results.Ok(new { id, valid = res.Valid, expectedHash = res.ExpectedHash, actualHash = res.ActualHash });
});

app.MapPost("/api/backups/{id}/restore", (string id, ThreatMonitorService svc) =>
{
    var res = svc.RestoreBackup(id);
    return res.Success ? Results.Ok(new { message = res.Message }) : Results.BadRequest(new { message = res.Message });
});

app.Run();
