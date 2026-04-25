"use strict";

const S = {
  alerts: [],
  charts: {},
  page: 'dashboard',
  socket: null,
};

const C = {
  CRITICAL: '#f25555',
  HIGH: '#f5a623',
  MEDIUM: '#3ec97a',
  LOW: '#4c9cf8',
  INFO: '#7a8799'
};

// ─── Socket.IO ────────────────────────────
function connectSocket() {
  S.socket = io();

  S.socket.on('connect', () => {
    ge('engine-label').textContent = 'Connected (Socket.IO)';
    fetchStats();
  });

  S.socket.on('init_alerts', (data) => {
    S.alerts = data.alerts || [];
    renderDashTable();
    updateTimelineChart();
    if(S.page === 'alerts') renderSearchTable();
    if(S.page === 'anomalies') renderAnomalyTable();
  });

  S.socket.on('new_alert', (a) => {
    S.alerts.unshift(a);
    if(!a.is_anomaly) S.recentAlertCount = (S.recentAlertCount || 0) + 1;
    if(S.alerts.length > 2000) S.alerts.pop(); // Keep browser fast
    renderDashTable();
    updateTimelineChart();
    if(S.page === 'alerts') renderSearchTable();
    if(S.page === 'anomalies') renderAnomalyTable();
    fetchStats();
  });
}

// ─── EPS Tracker ──────────────────────────
setInterval(() => {
  const el = ge('m-eps');
  if(el) el.textContent = ((S.recentAlertCount || 0) / 1.0).toFixed(1);
  S.recentAlertCount = 0;
}, 1000);

function fetchStats() {
  fetch('/api/stats').then(r=>r.json()).then(d=>{
    ge('m-alerts').textContent = Number(d.total_alerts).toLocaleString();
    ge('m-crit').textContent = Number(d.critical_alerts).toLocaleString();
    ge('m-anomalies').textContent = Number(d.anomalies).toLocaleString();
  });
}

// ─── Chart.js Timeline ────────────────────
function initTimeline() {
  const ctx = ge('timelineChart');
  if(!ctx) return;
  S.charts.timeline = new Chart(ctx, {
    type: 'bar',
    data: { labels: [], datasets: [] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: { mode: 'index', intersect: false }
      },
      scales: {
        x: { stacked: true },
        y: { stacked: true, beginAtZero: true }
      },
      animation: { duration: 0 } // Fast updates
    }
  });
}

function updateTimelineChart() {
  if(!S.charts.timeline) return;
  const c = S.charts.timeline;
  
  // Aggregate by minute for the last 15 minutes
  const now = Date.now();
  const bins = {};
  for(let i=14; i>=0; i--) {
    let t = new Date(now - i*60000).toISOString().substring(0,16);
    bins[t] = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  }

  S.alerts.forEach(a => {
    let t = a.timestamp.substring(0,16);
    if(bins[t] && !a.is_anomaly) bins[t][a.severity || 'INFO']++;
  });

  c.data.labels = Object.keys(bins).map(k => k.split('T')[1]);
  c.data.datasets = ['CRITICAL','HIGH','MEDIUM','LOW'].map(sev => ({
    label: sev,
    data: Object.values(bins).map(b => b[sev]),
    backgroundColor: C[sev]
  }));
  c.update();
}

function replayTimeline() {
  // Replay animation effect
  const c = S.charts.timeline;
  if(!c) return;
  c.options.animation = { duration: 1500, easing: 'easeInOutQuart' };
  c.update();
  setTimeout(()=> c.options.animation = {duration:0}, 1600);
}

// ─── Render Tables ────────────────────────
function renderDashTable() {
  const t = ge('dash-tbody'); if(!t) return;
  t.innerHTML = S.alerts.filter(a=>!a.is_anomaly).slice(0, 10).map(a => 
    `<tr onclick="showDetail(${a.id})">
      <td><span class="sev sev-${a.severity}">${a.severity}</span></td>
      <td>${fmtTime(a.timestamp)}</td>
      <td style="color:var(--blue)">${esc(a.snort_id)}</td>
      <td>${esc(a.src_ip||'')}</td>
      <td>${esc(a.dst_ip||'')}</td>
    </tr>`
  ).join('');
}

function renderSearchTable() {
  const t = ge('alerts-tbody'); if(!t) return;
  const q = (ge('f-search').value || '').toLowerCase();
  
  const filtered = S.alerts.filter(a => {
    if(!q) return !a.is_anomaly; // by default don't show anomalies in alert list
    if(a.is_anomaly) return false;
    const txt = `${a.severity} ${a.src_ip} ${a.dst_ip} ${a.msg}`.toLowerCase();
    return txt.includes(q);
  });

  t.innerHTML = filtered.slice(0,50).map(a => 
    `<tr onclick="showDetail(${a.id})">
      <td>${fmtTime(a.timestamp)}</td>
      <td><span class="sev sev-${a.severity}">${a.severity}</span></td>
      <td style="color:var(--text);font-family:var(--sans)">${esc(a.snort_id)}</td>
      <td>${esc(a.msg)}</td>
      <td>${esc(a.src_ip)}:${a.src_port||''}</td>
      <td>${esc(a.dst_ip)}:${a.dst_port||''}</td>
    </tr>`
  ).join('');
}

function renderAnomalyTable() {
  const t = ge('anomaly-tbody'); if(!t) return;
  const anoms = S.alerts.filter(a => a.is_anomaly);
  ge('nav-count-anomalies').textContent = anoms.length;

  t.innerHTML = anoms.slice(0, 50).map(a =>
    `<tr>
      <td>${fmtTime(a.timestamp)}</td>
      <td style="font-family:var(--mono);color:var(--purple)">${esc(a.src_ip)}</td>
      <td style="font-weight:bold">${Number(a.anomaly_score).toFixed(3)}</td>
      <td style="font-family:var(--sans);color:var(--text2)">${esc(a.anomaly_reason)}</td>
    </tr>`
  ).join('');
}

function filterAlerts() { renderSearchTable(); }

function simulateAttack() {
  fetch('/api/inject_test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sig_id: 2000001,
      msg: "Simulated SQL Injection",
      severity: "CRITICAL",
      src_ip: "10.0.0." + Math.floor(Math.random()*255)
    })
  });
}

function showDetail(id) {
  const a = S.alerts.find(x => x.id === id); if(!a) return;
  ge('alert-detail-body').innerHTML = `
    <div class="detail-grid">
      <div class="detail-item"><div class="d-key">Severity</div><div class="d-val"><span class="sev sev-${a.severity}">${a.severity}</span></div></div>
      <div class="detail-item"><div class="d-key">Protocol</div><div class="d-val">${a.proto}</div></div>
      <div class="detail-item span-2"><div class="d-key">Message</div><div class="d-val">${esc(a.msg)}</div></div>
      <div class="detail-item"><div class="d-key">Source</div><div class="d-val">${esc(a.src_ip)}:${a.src_port||''}</div></div>
      <div class="detail-item"><div class="d-key">Destination</div><div class="d-val">${esc(a.dst_ip)}:${a.dst_port||''}</div></div>
      <div class="detail-item span-2"><div class="d-key">Timestamp</div><div class="d-val">${a.timestamp}</div></div>
    </div>
  `;
  ge('modal-alert').classList.add('open');
}

function closeModal(id) { ge(id).classList.remove('open'); }

// ─── Routing ──────────────────────────────
function nav(page) {
  S.page = page;
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
  ge(`page-${page}`).classList.add('active');
  document.querySelector(`[data-page="${page}"]`).classList.add('active');
  if(page === 'alerts') renderSearchTable();
  if(page === 'anomalies') renderAnomalyTable();
}
function toggleSidebar() { ge('sidebar').classList.toggle('open'); }

// ─── Utils ────────────────────────────────
const ge = id => document.getElementById(id);
const esc = s => String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
function fmtTime(iso) { try { return new Date(iso).toLocaleTimeString('en-US'); } catch { return iso; } }

// ─── Boot ─────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  initTimeline();
  connectSocket();
});
