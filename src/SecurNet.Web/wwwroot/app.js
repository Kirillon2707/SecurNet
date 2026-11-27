const sevMap = { 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical' };
const statusMap = { 1: 'Open', 2: 'Investigating', 3: 'Mitigated', 4: 'Closed' };

function showBanner(msg) {
  const el = document.getElementById('validationBanner');
  el.textContent = msg;
  el.classList.remove('hidden');
}

async function loadData() {
  const search = encodeURIComponent(document.getElementById('filterSearch').value || '');
  const severity = document.getElementById('filterSeverity').value;
  const status = document.getElementById('filterStatus').value;
  const qs = `?search=${search}${severity ? '&severity=' + severity : ''}${status ? '&status=' + status : ''}`;

  const [summary, incidents, nodes, rules, audits, backups] = await Promise.all([
    fetch('/api/summary').then(r => r.json()),
    fetch('/api/incidents' + qs).then(r => r.json()),
    fetch('/api/nodes').then(r => r.json()),
    fetch('/api/firewall').then(r => r.json()),
    fetch('/api/audit').then(r => r.json()),
    fetch('/api/backups').then(r => r.json())
  ]);

  document.getElementById('sysVersion').textContent = 'v' + summary.version;
  document.getElementById('kpiNodes').textContent = summary.totalNodes;
  document.getElementById('kpiOpen').textContent = summary.openIncidents;
  document.getElementById('kpiCritical').textContent = summary.criticalIncidents;
  document.getElementById('kpiRisk').textContent = summary.averageRiskScore;
  document.getElementById('kpiAuditBackup').textContent = `${summary.auditEntries} / ${summary.backupsCount}`;

  document.getElementById('incidentsBody').innerHTML = incidents.map(i => {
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

  document.getElementById('auditBody').innerHTML = audits.slice(0, 6).map(a => `
    <tr>
      <td>${a.id}</td>
      <td><code>${a.action}</code></td>
      <td>${a.targetId}</td>
      <td>${a.details}</td>
      <td><span class="badge ${a.success ? 'ok-badge' : 'err-badge'}">${a.success ? 'OK' : 'FAIL'}</span></td>
    </tr>
  `).join('');

  document.getElementById('backupsBody').innerHTML = backups.map(b => `
    <tr>
      <td>${b.id}</td>
      <td><code>${b.sha256Checksum.slice(0, 14)}...</code></td>
      <td>${b.incidentsCount}</td>
      <td>
        <button class="btn-sm" onclick="verifyBackup('${b.id}')">SHA-256</button>
        <button class="btn-sm" onclick="restoreBackup('${b.id}')">Восстановить</button>
      </td>
    </tr>
  `).join('');
}

async function mitigate(id) {
  await fetch(`/api/incidents/${id}/status?status=3`, { method: 'PATCH' });
  showBanner(`Инцидент ${id} переведён в статус Mitigated, риск узла пересчитан.`);
  await loadData();
}

async function verifyBackup(id) {
  const res = await fetch(`/api/backups/${id}/verify`, { method: 'POST' }).then(r => r.json());
  showBanner(`Проверка целостности ${id}: ${res.valid ? 'УСПЕШНО (SHA-256 совпал)' : 'ОШИБКА ХЕША'}.`);
  await loadData();
}

async function restoreBackup(id) {
  const res = await fetch(`/api/backups/${id}/restore`, { method: 'POST' }).then(r => r.json());
  showBanner(res.message);
  await loadData();
}

document.getElementById('btnCreateBackup').addEventListener('click', async () => {
  const bkp = await fetch('/api/backups', { method: 'POST' }).then(r => r.json());
  showBanner(`Создана резервная копия ${bkp.id} (SHA-256: ${bkp.sha256Checksum.slice(0, 16)}...).`);
  await loadData();
});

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
  showBanner('Зарегистрирован новый инцидент, запись добавлена в журнал аудита.');
  await loadData();
});

['filterSearch', 'filterSeverity', 'filterStatus'].forEach(id => {
  document.getElementById(id).addEventListener('input', loadData);
  document.getElementById(id).addEventListener('change', loadData);
});

loadData();
