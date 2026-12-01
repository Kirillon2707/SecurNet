const sevMap = { 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical' };
const statusMap = { 1: 'Open', 2: 'Investigating', 3: 'Mitigated', 4: 'Closed' };

let useStaticMode = null;

function createInitialStaticState() {
  return {
    incidentSeq: 3,
    auditSeq: 2,
    backupSeq: 1,
    nodes: [
      { id: 'NODE-01', hostname: 'gw-perimeter-01.securnet.local', ipAddress: '10.10.0.1', cpuLoadPercent: 34, openPortsCount: 3, riskScore: 2.4, status: 'Online' },
      { id: 'NODE-02', hostname: 'db-core-01.securnet.local', ipAddress: '10.10.2.15', cpuLoadPercent: 62, openPortsCount: 2, riskScore: 4.1, status: 'Online' },
      { id: 'NODE-03', hostname: 'app-portal-01.securnet.local', ipAddress: '10.10.1.24', cpuLoadPercent: 78, openPortsCount: 5, riskScore: 6.8, status: 'Warning' },
      { id: 'NODE-04', hostname: 'dc-ad-01.securnet.local', ipAddress: '10.10.0.10', cpuLoadPercent: 41, openPortsCount: 7, riskScore: 5.2, status: 'Online' }
    ],
    incidents: [
      { id: 'INC-2026-002', title: 'Подозрительная SQL-конструкция в параметре запроса', category: 'SQL Injection Probe', sourceIp: '91.132.147.88', targetNodeId: 'NODE-03', severity: 4, status: 1, detectedAtUtc: new Date(Date.now() - 45 * 60000).toISOString() },
      { id: 'INC-2026-001', title: 'Множественные неудачные попытки SSH-аутентификации', category: 'Brute Force', sourceIp: '185.220.101.42', targetNodeId: 'NODE-01', severity: 3, status: 2, detectedAtUtc: new Date(Date.now() - 120 * 60000).toISOString() },
      { id: 'INC-2026-003', title: 'Аномальное сканирование портов внутренней подсети', category: 'Port Scan', sourceIp: '10.10.1.99', targetNodeId: 'NODE-04', severity: 2, status: 3, detectedAtUtc: new Date(Date.now() - 300 * 60000).toISOString() }
    ],
    rules: [
      { id: 'FW-01', name: 'Блокировка известного Tor Exit Node', sourceCidr: '185.220.101.0/24', destinationPort: 22, protocol: 'TCP', action: 'DENY', enabled: true },
      { id: 'FW-02', name: 'Ограничение доступа к порту СУБД', sourceCidr: '10.10.1.0/24', destinationPort: 5432, protocol: 'TCP', action: 'ALLOW', enabled: true }
    ],
    audits: [
      { id: 'AUD-0002', action: 'BACKUP_CREATED', targetId: 'BKP-20261127-001', details: 'Создан начальный снапшот состояния системы.', success: true },
      { id: 'AUD-0001', action: 'SYSTEM_BOOT', targetId: 'SECURNET-CORE', details: 'Инициализирована версия v1.1.0 (GitHub Pages Demo Mode).', success: true }
    ],
    backups: []
  };
}

let staticState = null;

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join('');
}

async function ensureStaticState() {
  if (staticState) return staticState;
  const saved = localStorage.getItem('securnet_demo_state_v1');
  if (saved) {
    try {
      staticState = JSON.parse(saved);
      return staticState;
    } catch {}
  }
  staticState = createInitialStaticState();
  const payload = JSON.stringify({ nodes: staticState.nodes, incidents: staticState.incidents, rules: staticState.rules });
  staticState.backups.push({
    id: 'BKP-20261127-001',
    payloadJson: payload,
    sha256Checksum: await sha256Hex(payload),
    incidentsCount: staticState.incidents.length,
    rulesCount: staticState.rules.length,
    integrityVerified: true
  });
  saveStaticState();
  return staticState;
}

function saveStaticState() {
  if (staticState) {
    localStorage.setItem('securnet_demo_state_v1', JSON.stringify(staticState));
  }
}

function addStaticAudit(action, targetId, details, success = true) {
  staticState.auditSeq++;
  staticState.audits.unshift({
    id: 'AUD-' + String(staticState.auditSeq).padStart(4, '0'),
    action,
    targetId,
    details,
    success
  });
}

function recalculateStaticNodeRisk(nodeId) {
  const node = staticState.nodes.find(n => n.id === nodeId);
  if (!node) return;
  const active = staticState.incidents.filter(i => i.targetNodeId === nodeId && i.status !== 3 && i.status !== 4);
  const baseRisk = 1.5 + node.openPortsCount * 0.3;
  const penalty = active.reduce((acc, i) => acc + i.severity * 1.1, 0);
  node.riskScore = Math.min(10.0, Math.round((baseRisk + penalty) * 10) / 10);
  node.status = node.riskScore >= 6.0 ? 'Warning' : 'Online';
}

async function detectMode() {
  if (useStaticMode !== null) return useStaticMode;
  try {
    const res = await fetch('/api/summary');
    if (res.ok) {
      useStaticMode = false;
      return false;
    }
  } catch {}
  useStaticMode = true;
  await ensureStaticState();
  return true;
}

function showBanner(msg) {
  const el = document.getElementById('validationBanner');
  el.textContent = msg;
  el.classList.remove('hidden');
}

async function loadData() {
  const isStatic = await detectMode();
  const rawSearch = document.getElementById('filterSearch').value || '';
  const severity = document.getElementById('filterSeverity').value;
  const status = document.getElementById('filterStatus').value;

  let summary, incidents, nodes, rules, audits, backups;

  if (!isStatic) {
    const search = encodeURIComponent(rawSearch);
    const qs = `?search=${search}${severity ? '&severity=' + severity : ''}${status ? '&status=' + status : ''}`;
    [summary, incidents, nodes, rules, audits, backups] = await Promise.all([
      fetch('/api/summary').then(r => r.json()),
      fetch('/api/incidents' + qs).then(r => r.json()),
      fetch('/api/nodes').then(r => r.json()),
      fetch('/api/firewall').then(r => r.json()),
      fetch('/api/audit').then(r => r.json()),
      fetch('/api/backups').then(r => r.json())
    ]);
  } else {
    const st = await ensureStaticState();
    nodes = st.nodes;
    rules = st.rules;
    audits = st.audits;
    backups = st.backups;
    incidents = st.incidents.filter(i => {
      if (severity && String(i.severity) !== severity) return false;
      if (status && String(i.status) !== status) return false;
      if (rawSearch.trim()) {
        const q = rawSearch.trim().toLowerCase();
        return i.title.toLowerCase().includes(q) || i.sourceIp.toLowerCase().includes(q) || i.category.toLowerCase().includes(q) || i.id.toLowerCase().includes(q);
      }
      return true;
    });
    summary = {
      version: '1.1.0 (Web Demo)',
      totalNodes: nodes.length,
      openIncidents: st.incidents.filter(i => i.status === 1 || i.status === 2).length,
      criticalIncidents: st.incidents.filter(i => i.severity === 4 && i.status !== 4).length,
      averageRiskScore: Math.round((nodes.reduce((s, n) => s + n.riskScore, 0) / nodes.length) * 100) / 100,
      auditEntries: audits.length,
      backupsCount: backups.length
    };
  }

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
  if (!(await detectMode())) {
    await fetch(`/api/incidents/${id}/status?status=3`, { method: 'PATCH' });
  } else {
    const item = staticState.incidents.find(i => i.id === id);
    if (item) {
      item.status = 3;
      recalculateStaticNodeRisk(item.targetNodeId);
      addStaticAudit('INCIDENT_STATUS_CHANGED', id, 'Статус изменён на Mitigated.', true);
      saveStaticState();
    }
  }
  showBanner(`Инцидент ${id} переведён в статус Mitigated, риск узла пересчитан.`);
  await loadData();
}

async function verifyBackup(id) {
  if (!(await detectMode())) {
    const res = await fetch(`/api/backups/${id}/verify`, { method: 'POST' }).then(r => r.json());
    showBanner(`Проверка целостности ${id}: ${res.valid ? 'УСПЕШНО (SHA-256 совпал)' : 'ОШИБКА ХЕША'}.`);
  } else {
    const bkp = staticState.backups.find(b => b.id === id);
    if (bkp) {
      const actual = await sha256Hex(bkp.payloadJson);
      const valid = actual === bkp.sha256Checksum;
      addStaticAudit('BACKUP_VERIFIED', id, valid ? 'Контрольная сумма SHA-256 подтверждена.' : 'Ошибка целостности!', valid);
      saveStaticState();
      showBanner(`Проверка целостности ${id}: ${valid ? 'УСПЕШНО (SHA-256 совпал)' : 'ОШИБКА ХЕША'}.`);
    }
  }
  await loadData();
}

async function restoreBackup(id) {
  if (!(await detectMode())) {
    const res = await fetch(`/api/backups/${id}/restore`, { method: 'POST' }).then(r => r.json());
    showBanner(res.message);
  } else {
    const bkp = staticState.backups.find(b => b.id === id);
    if (bkp) {
      const actual = await sha256Hex(bkp.payloadJson);
      if (actual === bkp.sha256Checksum) {
        const restored = JSON.parse(bkp.payloadJson);
        staticState.nodes = restored.nodes;
        staticState.incidents = restored.incidents;
        staticState.rules = restored.rules;
        addStaticAudit('BACKUP_RESTORED', id, 'Состояние информационной системы успешно восстановлено.', true);
        saveStaticState();
        showBanner('Состояние информационной системы успешно восстановлено.');
      } else {
        showBanner('Нарушена целостность контрольной суммы SHA-256.');
      }
    }
  }
  await loadData();
}

document.getElementById('btnCreateBackup').addEventListener('click', async () => {
  if (!(await detectMode())) {
    const bkp = await fetch('/api/backups', { method: 'POST' }).then(r => r.json());
    showBanner(`Создана резервная копия ${bkp.id} (SHA-256: ${bkp.sha256Checksum.slice(0, 16)}...).`);
  } else {
    staticState.backupSeq++;
    const payload = JSON.stringify({ nodes: staticState.nodes, incidents: staticState.incidents, rules: staticState.rules });
    const checksum = await sha256Hex(payload);
    const id = `BKP-20261201-${String(staticState.backupSeq).padStart(3, '0')}`;
    staticState.backups.unshift({
      id,
      payloadJson: payload,
      sha256Checksum: checksum,
      incidentsCount: staticState.incidents.length,
      rulesCount: staticState.rules.length,
      integrityVerified: true
    });
    addStaticAudit('BACKUP_CREATED', id, `Создан снапшот SHA-256: ${checksum.slice(0, 16)}...`, true);
    saveStaticState();
    showBanner(`Создана резервная копия ${id} (SHA-256: ${checksum.slice(0, 16)}...).`);
  }
  await loadData();
});

document.getElementById('btnNewIncident').addEventListener('click', async () => {
  const newIncident = {
    title: 'Аномальный всплеск HTTP-запросов к API',
    category: 'DDoS / Rate Spike',
    sourceIp: '45.155.205.77',
    targetNodeId: 'NODE-03',
    severity: 3,
    description: 'Обнаружено превышение порога запросов с внешнего адреса.'
  };
  if (!(await detectMode())) {
    await fetch('/api/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newIncident)
    });
  } else {
    staticState.incidentSeq++;
    const id = `INC-2026-${String(staticState.incidentSeq).padStart(3, '0')}`;
    staticState.incidents.unshift({ ...newIncident, id, status: 1, detectedAtUtc: new Date().toISOString() });
    recalculateStaticNodeRisk(newIncident.targetNodeId);
    addStaticAudit('INCIDENT_CREATED', id, `Зарегистрирован инцидент (High) от ${newIncident.sourceIp}.`, true);
    saveStaticState();
  }
  showBanner('Зарегистрирован новый инцидент, запись добавлена в журнал аудита.');
  await loadData();
});

document.getElementById('btnExportCsv').addEventListener('click', async () => {
  if (!(await detectMode())) {
    window.location.href = '/api/incidents/export';
    return;
  }
  const rows = ['Id;Title;Category;SourceIp;TargetNodeId;Severity;Status;DetectedAtUtc'];
  for (const i of staticState.incidents) {
    rows.push(`${i.id};${i.title.replace(/;/g, ',')};${i.category};${i.sourceIp};${i.targetNodeId};${sevMap[i.severity]};${statusMap[i.status]};${i.detectedAtUtc}`);
  }
  const blob = new Blob(['\uFEFF' + rows.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'securnet-incidents-report.csv';
  a.click();
  URL.revokeObjectURL(url);
  addStaticAudit('REPORT_EXPORTED', 'CSV', `Экспортировано записей: ${staticState.incidents.length}.`, true);
  saveStaticState();
  showBanner('Отчёт securnet-incidents-report.csv сформирован и загружен.');
  await loadData();
});

['filterSearch', 'filterSeverity', 'filterStatus'].forEach(id => {
  document.getElementById(id).addEventListener('input', loadData);
  document.getElementById(id).addEventListener('change', loadData);
});

loadData();
