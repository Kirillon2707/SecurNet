using SecurNet.Core.Models;
using SecurNet.Core.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<ThreatMonitorService>();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/summary", (ThreatMonitorService svc) => Results.Ok(svc.GetDashboardSummary()));
app.MapGet("/api/nodes", (ThreatMonitorService svc) => Results.Ok(svc.GetNodes()));
app.MapGet("/api/incidents", (ThreatMonitorService svc) => Results.Ok(svc.GetIncidents()));
app.MapPost("/api/incidents", (SecurityIncident incident, ThreatMonitorService svc) =>
{
    var created = svc.CreateIncident(incident);
    return Results.Created($"/api/incidents/{created.Id}", created);
});
app.MapPatch("/api/incidents/{id}/status", (string id, IncidentStatus status, ThreatMonitorService svc) =>
    svc.UpdateIncidentStatus(id, status) ? Results.Ok() : Results.NotFound());
app.MapGet("/api/firewall", (ThreatMonitorService svc) => Results.Ok(svc.GetFirewallRules()));
app.MapPost("/api/firewall", (FirewallRule rule, ThreatMonitorService svc) =>
{
    var added = svc.AddFirewallRule(rule);
    return Results.Created($"/api/firewall/{added.Id}", added);
});

app.Run();
