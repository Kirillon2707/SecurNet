const sevMap = { 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical' };
const statusMap = { 1: 'Open', 2: 'Investigating', 3: 'Mitigated', 4: 'Closed' };

async function loadData() {
  const [summary, incidents, nodes, rules] = await Promise.all([
    fetch('/api/summary').then(r => r.json()),
    fetch('/api/incidents').then(r => r.json()),
    fetch('/api/nodes').then(r => r.json()),
    fetch('/api/firewall').then(r => r.json())
  ]);

  document.getElementById('sysVersion').textContent = 'v' + summary.version;
  document.getElementById('kpiNodes').textContent = summary.totalNodes;
  document.getElementById('kpiOpen').textContent = summary.openIncidents;
  document.getElementById('kpiCritical').textContent = summary.criticalIncidents;
  document.getElementById('kpiRisk').textContent = summary.averageRiskScore;
  document.getElementById('kpiRules').textContent = summary.activeRules;

  const incBody = document.getElementById('incidentsBody');
  incBody.innerHTML = incidents.map(i => {
    const sev = sevMap[i.severity] || i.severity;
    const st = statusMap[i.status] || i.status;
    return `<tr>
      <td>${i.id}</td>
      <td>${i.title}</td>
      <td>${i.category}</td>
      <td><code>${i.sourceIp}</code></td>
      <td>${i.targetNodeId}</td>
      <td><span class="badge sev-${sev}">${sev}</span></td>
      <td>${st}</td>
      <td><button class="btn-sm" onclick="mitigate('${i.id}')">Локализовать</button></td>
    </tr>`;
  }).join('');

  document.getElementById('nodesBody').innerHTML = nodes.map(n => `
    <tr>
      <td>${n.id}</td>
      <td>${n.hostname}</td>
      <td><code>${n.ipAddress}</code></td>
      <td>${n.cpuLoadPercent}%</td>
      <td>${n.riskScore}</td>
      <td>${n.status}</td>
    </tr>
  `).join('');

  document.getElementById('rulesBody').innerHTML = rules.map(r => `
    <tr>
      <td>${r.id}</td>
      <td>${r.name}</td>
      <td><code>${r.sourceCidr}</code></td>
      <td>${r.destinationPort}/${r.protocol}</td>
      <td><strong>${r.action}</strong></td>
    </tr>
  `).join('');
}

async function mitigate(id) {
  await fetch(`/api/incidents/${id}/status?status=3`, { method: 'PATCH' });
  await loadData();
}

document.getElementById('btnNewIncident').addEventListener('click', async () => {
  await fetch('/api/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      title: 'Аномальный всплеск HTTP-запросов к API',
      category: 'DDoS / Rate Spike',
      sourceIp: '45.155.205.77',
      targetNodeId: 'NODE-03',
      severity: 3,
      description: 'Обнаружено превышение порога запросов с внешнего адреса.'
    })
  });
  await loadData();
});

loadData();
