const API_BASE = window.location.protocol.startsWith('http')
  ? window.location.origin
  : 'http://127.0.0.1:8000';

let state = {
  demoMode: true,
  backendOnline: false,
  scans: [],
  selectedGwFile: null
};

// ==================== NAVIGATION ====================
function switchTab(tabName) {
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.view').forEach(view => {
    view.classList.toggle('active', view.id === `view-${tabName}`);
  });
  if (tabName === 'reports') loadReportsTable();
  if (tabName === 'gateway') loadMyTransfers();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

document.querySelectorAll('.nav-btn').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.querySelectorAll('[data-goto]').forEach(el => {
  el.addEventListener('click', () => switchTab(el.dataset.goto));
});

document.getElementById('demoToggle').addEventListener('change', (e) => {
  state.demoMode = e.target.checked;
  loadDashboard();
  loadReportsTable();
});

// ==================== HELPERS ====================
function getRiskBadgeClass(risk) {
  if (risk === 'LOW RISK') return 'risk-low';
  if (risk === 'LOW-MODERATE') return 'risk-low-mod';
  if (risk === 'MODERATE') return 'risk-mod';
  if (risk === 'HIGH') return 'risk-high';
  return 'risk-crit';
}

function setBackendStatus(online) {
  state.backendOnline = online;
  const dot = document.getElementById('backendDot');
  const txt = document.getElementById('backendStatusText');
  dot.className = `status-dot ${online ? 'online' : 'offline'}`;
  txt.textContent = online ? 'API Connected' : 'Start Backend Server';
}

function renderScanCardHTML(scan) {
  return `
    <div class="scan-report-card">
      <div class="report-top">
        <div>
          <div class="report-kicker">CYBERSENTINEL ${scan.type} REPORT</div>
          <h2>${scan.target}</h2>
          <div style="margin-top:0.5rem">
            <span class="risk-badge ${getRiskBadgeClass(scan.risk)}">${scan.risk}</span>
            <span class="muted-small" style="margin-left:0.6rem">${scan.date}</span>
          </div>
        </div>
        <div class="report-score-pill">
          <div class="big-num">${scan.score}</div>
          <div class="lbl">RISK SCORE</div>
        </div>
      </div>

      <div class="report-section-title">FINDINGS</div>
      ${scan.findings.map(f => `<div class="finding-box"><i data-lucide="alert-triangle" class="amber-text"></i> <span>${f}</span></div>`).join('')}

      <div class="report-section-title">RECOMMENDATIONS</div>
      <div class="rec-list" style="margin-bottom:1.25rem">
        ${scan.recommendations.map(r => `<div class="rec-item"><i data-lucide="check-circle-2"></i> <span>${r}</span></div>`).join('')}
      </div>

      <div class="report-section-title">TECHNICAL DETAILS</div>
      <div class="tech-grid">
        ${Object.entries(scan.tech).map(([k, v]) => `
          <div class="tech-item">
            <span>${k}</span>
            <strong>${v}</strong>
          </div>
        `).join('')}
      </div>
    </div>
  `;
}

// ==================== 1. DASHBOARD API LOADER ====================
function renderDonutChart(distribution) {
  const dist = [
    { label: 'Low', count: distribution['Low'] || 0, color: '#10b981' },
    { label: 'Low-Moderate', count: distribution['Low-Moderate'] || 0, color: '#a3e635' },
    { label: 'Moderate', count: distribution['Moderate'] || 0, color: '#f59e0b' },
    { label: 'High', count: distribution['High'] || 0, color: '#f97316' },
    { label: 'Critical', count: distribution['Critical'] || 0, color: '#ef4444' }
  ];

  const total = dist.reduce((acc, d) => acc + d.count, 0) || 1;
  const radius = 68;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  const svg = document.getElementById('riskDonutSvg');
  svg.innerHTML = '';

  dist.forEach(item => {
    if (item.count === 0) return;
    const sliceLen = (item.count / total) * circumference;
    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', '100');
    circle.setAttribute('cy', '100');
    circle.setAttribute('r', radius);
    circle.setAttribute('fill', 'none');
    circle.setAttribute('stroke', item.color);
    circle.setAttribute('stroke-width', '26');
    circle.setAttribute('stroke-dasharray', `${Math.max(1, sliceLen - 2)} ${circumference}`);
    circle.setAttribute('stroke-dashoffset', -offset);
    svg.appendChild(circle);
    offset += sliceLen;
  });

  document.getElementById('riskDonutLegend').innerHTML = dist.map(d => `
    <div class="legend-item">
      <div class="legend-left"><span class="dot" style="background:${d.color}"></span> ${d.label}</div>
      <strong>${d.count}</strong>
    </div>
  `).join('');
}

async function loadDashboard() {
  try {
    const res = await fetch(`${API_BASE}/api/dashboard?demo=${state.demoMode}`);
    if (!res.ok) throw new Error('API Error');
    const data = await res.json();
    setBackendStatus(true);

    state.scans = data.recent_scans;
    document.getElementById('dashboardScoreNum').textContent = data.security_score;
    document.getElementById('dashboardScansCount').textContent = `BASED ON ${data.total_scans} SCANS`;

    const gauge = document.getElementById('dashboardGauge');
    const circumference = 465;
    gauge.style.strokeDashoffset = circumference - (data.security_score / 100) * circumference;

    renderDonutChart(data.distribution);

    document.getElementById('dashboardRecentTable').innerHTML = data.recent_scans.map(s => `
      <tr style="cursor:pointer" onclick="openReportModal('${s.id}')">
        <td><strong>${s.target}</strong></td>
        <td><span class="type-pill">${s.type}</span></td>
        <td><strong>${s.score}</strong></td>
        <td><span class="risk-badge ${getRiskBadgeClass(s.risk)}">${s.risk}</span></td>
        <td class="muted-small">${s.date}</td>
      </tr>
    `).join('');

    const gw = data.gateway_stats;
    document.getElementById('gwStatTotal').textContent = gw.total;
    document.getElementById('gwStatScanned').textContent = gw.scanned;
    document.getElementById('gwStatSafe').textContent = gw.safe;
    document.getElementById('gwStatSuspicious').textContent = gw.suspicious;
    document.getElementById('gwStatDangerous').textContent = gw.dangerous;
    document.getElementById('gwStatBlocked').textContent = gw.blocked;

    document.getElementById('dashboardTransfersList').innerHTML = data.recent_transfers.map(t => `
      <div class="transfer-row">
        <span class="mono-id">${t.id.slice(0, 4)}&bull;&bull;&bull;&bull;</span>
        <span class="muted-small">${t.type}</span>
        <span class="muted-small">${t.date}</span>
        <span class="risk-badge ${t.status === 'SAFE' ? 'risk-low' : 'risk-crit'}">
          ${t.status === 'SAFE' ? '&#10003; SAFE' : '&#9888; DANGEROUS'}
        </span>
      </div>
    `).join('');
  } catch (err) {
    setBackendStatus(false);
  }
}

// ==================== 2. FILE SCANNER ====================
async function handleFileScan(file) {
  if (!file) return;
  const resultEl = document.getElementById('fileScanResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = `<div class="panel">Uploading to backend sandbox for SHA-256, entropy &amp; static heuristic analysis...</div>`;

  try {
    const formData = new FormData();
    formData.append('file', file);
    const res = await fetch(`${API_BASE}/api/scan/file`, { method: 'POST', body: formData });
    const scan = await res.json();
    if (!res.ok) throw new Error(scan.detail || 'File scan failed');

    resultEl.innerHTML = renderScanCardHTML(scan);
    lucide.createIcons();
    loadDashboard();
  } catch (err) {
    resultEl.innerHTML = `<div class="finding-box"><i data-lucide="alert-triangle" class="red-text"></i> ${err.message}. Make sure the FastAPI backend is running.</div>`;
    lucide.createIcons();
  }
}

const fileDropzone = document.getElementById('fileDropzone');
const fileInput = document.getElementById('fileInput');
fileDropzone.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', (e) => handleFileScan(e.target.files[0]));
fileDropzone.addEventListener('dragover', (e) => { e.preventDefault(); fileDropzone.classList.add('dragover'); });
fileDropzone.addEventListener('dragleave', () => fileDropzone.classList.remove('dragover'));
fileDropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  fileDropzone.classList.remove('dragover');
  handleFileScan(e.dataTransfer.files[0]);
});

// ==================== 3. WI-FI SCANNER ====================
document.getElementById('assessWifiBtn').addEventListener('click', async () => {
  const payload = {
    ssid: document.getElementById('wifiSsid').value,
    security_type: document.getElementById('wifiSecurity').value,
    dns_status: document.getElementById('wifiDns').value,
    is_public: document.getElementById('wifiPublic').checked,
    password_protected: document.getElementById('wifiPassword').checked,
    https_only: document.getElementById('wifiHttps').checked
  };

  const resEl = document.getElementById('wifiScanResult');
  resEl.classList.remove('hidden');
  resEl.innerHTML = `<div class="panel">Assessing wireless security profile...</div>`;

  try {
    const res = await fetch(`${API_BASE}/api/scan/wifi`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const scan = await res.json();
    resEl.innerHTML = renderScanCardHTML(scan);
    lucide.createIcons();
    loadDashboard();
  } catch (err) {
    resEl.innerHTML = `<div class="finding-box">Backend error: ${err.message}</div>`;
  }
});

// ==================== 4. WEBSITE SCANNER ====================
document.getElementById('analyzeUrlBtn').addEventListener('click', async () => {
  const url = document.getElementById('urlInput').value.trim();
  if (!url) return;

  const resEl = document.getElementById('urlScanResult');
  resEl.classList.remove('hidden');
  resEl.innerHTML = `<div class="panel">Analyzing URL structure and domain indicators...</div>`;

  try {
    const res = await fetch(`${API_BASE}/api/scan/url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const scan = await res.json();
    if (!res.ok) throw new Error(scan.detail || 'URL scan failed');
    resEl.innerHTML = renderScanCardHTML(scan);
    lucide.createIcons();
    loadDashboard();
  } catch (err) {
    resEl.innerHTML = `<div class="finding-box">${err.message}</div>`;
  }
});

// ==================== 5. QR CODE DETECTOR ====================
const qrDropzone = document.getElementById('qrDropzone');
const qrInput = document.getElementById('qrInput');
qrDropzone.addEventListener('click', () => qrInput.click());

qrInput.addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = function(evt) {
    const img = new Image();
    img.onload = async function() {
      const canvas = document.getElementById('qrCanvas');
      const ctx = canvas.getContext('2d');
      canvas.width = img.width;
      canvas.height = img.height;
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = typeof jsQR !== 'undefined' ? jsQR(imageData.data, imageData.width, imageData.height) : null;
      const decodedPayload = code ? code.data : 'Unable to detect standard QR matrix in uploaded image';

      const resEl = document.getElementById('qrScanResult');
      resEl.classList.remove('hidden');
      resEl.innerHTML = `<div class="panel">Sending decoded QR payload to backend analyzer...</div>`;

      try {
        const res = await fetch(`${API_BASE}/api/scan/qr`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ filename: file.name, payload: decodedPayload })
        });
        const scan = await res.json();
        resEl.innerHTML = renderScanCardHTML(scan);
        lucide.createIcons();
        loadDashboard();
      } catch (err) {
        resEl.innerHTML = `<div class="finding-box">Backend error: ${err.message}</div>`;
      }
    };
    img.src = evt.target.result;
  };
  reader.readAsDataURL(file);
});

// ==================== 6. SECURE GATEWAY ====================
document.querySelectorAll('.sub-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.sub-tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll('.gw-tab-panel').forEach(p => p.classList.add('hidden'));
    document.getElementById(`gw-${tab.dataset.gwtab}`).classList.remove('hidden');
    if (tab.dataset.gwtab === 'mytransfers') loadMyTransfers();
  });
});

const gwDropzone = document.getElementById('gwDropzone');
const gwFileInput = document.getElementById('gwFileInput');
gwDropzone.addEventListener('click', () => gwFileInput.click());
gwFileInput.addEventListener('change', (e) => {
  const f = e.target.files[0];
  if (f) {
    state.selectedGwFile = f;
    document.getElementById('gwSelectedFileName').textContent = `Selected: ${f.name}`;
  }
});

document.querySelectorAll('.sample-chip').forEach(chip => {
  chip.addEventListener('click', () => {
    const kind = chip.dataset.sample;
    if (kind === 'harmless') {
      state.selectedGwFile = new File(['CyberSentinel clean verification note.'], 'notes_harmless.txt', { type: 'text/plain' });
    } else if (kind === 'macro') {
      state.selectedGwFile = new File(['Sub AutoOpen()
CreateObject("WScript.Shell")
End Sub'], 'invoice_macro.docm', { type: 'application/vnd.ms-word.document.macroEnabled.12' });
    } else {
      state.selectedGwFile = new File(['X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'], 'eicar_test.com', { type: 'application/octet-stream' });
    }
    document.getElementById('gwSelectedFileName').textContent = `Sample loaded: ${state.selectedGwFile.name}`;
  });
});

document.getElementById('generateTransferBtn').addEventListener('click', async () => {
  if (!state.selectedGwFile) {
    alert('Please choose a file or pick one of the test samples first.');
    return;
  }
  const recipient = document.getElementById('gwRecipient').value.trim() || 'recipient@example.com';
  const formData = new FormData();
  formData.append('file', state.selectedGwFile);
  formData.append('recipient', recipient);

  const banner = document.getElementById('gwCreatedBanner');
  banner.classList.remove('hidden');
  banner.innerHTML = `<div class="panel">Quarantining and scanning file on backend...</div>`;

  try {
    const res = await fetch(`${API_BASE}/api/gateway/upload`, { method: 'POST', body: formData });
    const t = await res.json();
    if (!res.ok) throw new Error(t.detail || 'Upload failed');

    const shareUrl = `${API_BASE}/?transfer=${t.id}&code=${t.code}`;
    banner.innerHTML = `
      <div class="scan-report-card">
        <div class="report-kicker">QUARANTINE SCAN COMPLETE</div>
        <h3>${t.filename} &mdash; <span class="risk-badge ${t.status === 'SAFE' ? 'risk-low' : 'risk-crit'}">${t.status}</span></h3>
        <p class="muted-small" style="margin:0.5rem 0 1rem">
          Transfer ID: <strong>${t.id}</strong> &bull; Access Code: <strong>${t.code}</strong> &bull; Recipient: <strong>${t.recipient}</strong>
        </p>
        ${t.status === 'SAFE'
          ? `<a class="btn btn-primary btn-sm" target="_blank" href="https://wa.me/?text=${encodeURIComponent(`CyberSentinel Verified File (${t.filename}) - Link: ${shareUrl} | ID: ${t.id} | Code: ${t.code}`)}">Share secure link on WhatsApp</a>`
          : `<div class="finding-box"><i data-lucide="shield-x" class="red-text"></i> File blocked in quarantine (${t.findings[0]}). Download disabled for recipient.</div>`
        }
      </div>
    `;
    lucide.createIcons();
    loadDashboard();
    loadMyTransfers();
  } catch (err) {
    banner.innerHTML = `<div class="finding-box">${err.message}</div>`;
  }
});

async function loadMyTransfers() {
  try {
    const res = await fetch(`${API_BASE}/api/gateway/transfers`);
    const list = await res.json();
    const container = document.getElementById('myTransfersContainer');
    if (!list.length) {
      container.innerHTML = `<div class="empty-state"><i data-lucide="inbox"></i><p>No transfers yet.</p></div>`;
      lucide.createIcons();
      return;
    }
    container.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>TRANSFER ID</th><th>FILE</th><th>RECIPIENT</th><th>ACCESS CODE</th><th>STATUS</th></tr>
          </thead>
          <tbody>
            ${list.map(t => `
              <tr>
                <td class="mono-id">${t.id}</td>
                <td><strong>${t.filename}</strong></td>
                <td>${t.recipient}</td>
                <td class="mono-id">${t.code}</td>
                <td><span class="risk-badge ${t.status === 'SAFE' ? 'risk-low' : 'risk-crit'}">${t.status}</span></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;
  } catch {}
}

document.getElementById('viewTransferBtn').addEventListener('click', async () => {
  let idVal = document.getElementById('receiveIdInput').value.trim();
  let codeVal = document.getElementById('receiveCodeInput').value.trim();
  const linkVal = document.getElementById('receiveLinkInput').value.trim();

  if (linkVal) {
    try {
      const u = new URL(linkVal);
      idVal = u.searchParams.get('transfer') || idVal;
      codeVal = u.searchParams.get('code') || codeVal;
    } catch {}
  }

  const box = document.getElementById('receiveResultBox');
  box.classList.remove('hidden');
  box.innerHTML = `<div class="panel">Verifying quarantine status...</div>`;

  try {
    const res = await fetch(`${API_BASE}/api/gateway/verify?transfer_id=${encodeURIComponent(idVal)}&access_code=${encodeURIComponent(codeVal)}`);
    const match = await res.json();
    if (!res.ok) throw new Error(match.detail || 'Transfer not found');

    box.innerHTML = `
      <div class="scan-report-card">
        <div class="report-kicker">VERIFIED QUARANTINE RECORD</div>
        <h3>${match.filename} (${match.type})</h3>
        <p style="margin:0.5rem 0 1rem">Status: <span class="risk-badge ${match.status === 'SAFE' ? 'risk-low' : 'risk-crit'}">${match.status}</span></p>
        ${match.status === 'SAFE'
          ? (match.can_download
              ? `<a class="btn btn-primary btn-sm" href="${API_BASE}/api/gateway/download/${match.id}?access_code=${encodeURIComponent(match.code)}">Download Verified File</a>`
              : `<div class="muted-small">Demo record cleared as SAFE. Upload a real file in Send tab to test binary file download.</div>`)
          : `<div class="finding-box"><i data-lucide="ban" class="red-text"></i> Download blocked: ${match.findings[0]}</div>`
        }
      </div>
    `;
    lucide.createIcons();
  } catch (err) {
    box.innerHTML = `<div class="finding-box">${err.message}</div>`;
  }
});

// ==================== 7. REPORTS TABLE & MODAL ====================
async function loadReportsTable() {
  const search = document.getElementById('reportSearch').value;
  const typeFilter = document.getElementById('reportTypeFilter').value;
  const riskFilter = document.getElementById('reportRiskFilter').value;

  try {
    const url = `${API_BASE}/api/reports?search=${encodeURIComponent(search)}&type_filter=${encodeURIComponent(typeFilter)}&risk_filter=${encodeURIComponent(riskFilter)}&demo=${state.demoMode}`;
    const res = await fetch(url);
    const filtered = await res.json();
    state.scans = filtered;

    document.getElementById('reportsTableBody').innerHTML = filtered.map(s => `
      <tr>
        <td class="muted-small">${s.date}</td>
        <td><span class="type-pill">${s.type}</span></td>
        <td><strong>${s.target}</strong></td>
        <td><strong>${s.score}</strong></td>
        <td><span class="risk-badge ${getRiskBadgeClass(s.risk)}">${s.risk}</span></td>
        <td>
          <button class="text-link" onclick="openReportModal('${s.id}')"><i data-lucide="eye"></i> View</button>
        </td>
      </tr>
    `).join('');
    lucide.createIcons();
  } catch {}
}

document.getElementById('reportSearch').addEventListener('input', loadReportsTable);
document.getElementById('reportTypeFilter').addEventListener('change', loadReportsTable);
document.getElementById('reportRiskFilter').addEventListener('change', loadReportsTable);

function openReportModal(scanId) {
  const scan = state.scans.find(s => s.id === scanId);
  if (!scan) return;
  document.getElementById('reportModalBody').innerHTML = renderScanCardHTML(scan);
  document.getElementById('reportModal').classList.remove('hidden');
  lucide.createIcons();
}

document.getElementById('closeReportModal').addEventListener('click', () => {
  document.getElementById('reportModal').classList.add('hidden');
});

// ==================== ACCOUNT MODAL ====================
document.getElementById('openAccountBtn').addEventListener('click', () => {
  document.getElementById('accountModal').classList.remove('hidden');
  lucide.createIcons();
});

document.getElementById('closeAccountModal').addEventListener('click', () => {
  document.getElementById('accountModal').classList.add('hidden');
});

document.querySelectorAll('.acc-nav-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.acc-nav-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.acc-tab').forEach(t => t.classList.add('hidden'));
    document.getElementById(`acc-${btn.dataset.acctab}`).classList.remove('hidden');
  });
});

// Handle shared link parameters (?transfer=...&code=...)
window.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  if (params.get('transfer')) {
    switchTab('gateway');
    document.querySelector('[data-gwtab="receive"]').click();
    document.getElementById('receiveIdInput').value = params.get('transfer');
    document.getElementById('receiveCodeInput').value = params.get('code') || '';
    document.getElementById('viewTransferBtn').click();
  }
  loadDashboard();
  loadReportsTable();
  lucide.createIcons();
});
