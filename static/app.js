const state = { incidents: [], filtered: [], services: {}, activeIncident: null, logAnalysis: null, settingsPassword: '' };
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

async function api(url, options = {}) {
  const response = await fetch(url, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
  return body;
}

function toast(message, type = '') {
  const node = document.createElement('div');
  node.className = `toast ${type}`;
  node.textContent = message;
  $('#toast-region').append(node);
  window.setTimeout(() => node.remove(), 5000);
}

function escapeHtml(value = '') {
  return String(value).replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[char]);
}

function showView(name, updateUrl = true) {
  $$('.view-panel').forEach(panel => panel.classList.toggle('hidden', panel.id !== `${name}-view`));
  $$('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.view === name));
  const active = $(`.nav-item[data-view="${name}"]`);
  $('#current-section').textContent = active ? active.textContent.trim() : 'Overview';
  if (updateUrl) {
    const targetPath = name === 'settings' ? '/settings' : '/';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
  }
  if (name === 'investigation') renderInvestigationList();
  if (name === 'recommendations') renderRecommendations();
  if (name === 'analytics') renderAnalytics();
  if (name === 'memory') loadMemory();
  if (name === 'settings') loadIntegrationSettings();
}

function severityClass(value) {
  return `badge-${String(value || '').toLowerCase()}`;
}

function statusBadge(item) {
  return `<span class="badge ${item.status === 'Resolved' ? 'badge-resolved' : 'badge-open'}">${escapeHtml(item.status)}</span>`;
}

function shortDate(value) {
  return value ? new Date(value).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
}

function renderTable(items, history = false) {
  return items.map(item => `<tr data-incident="${escapeHtml(item.incident_id)}">
    <td><span class="case-link">${escapeHtml(item.incident_id)}</span><div class="quiet-label">${escapeHtml(item.title)}</div></td>
    <td>${escapeHtml(item.incident_type)}</td><td><span class="badge ${severityClass(item.severity)}">${escapeHtml(item.severity)}</span></td>
    <td>${statusBadge(item)}</td>${history
      ? `<td><span class="badge ${item.resolution_status === 'verified' ? 'badge-resolved' : ''}">${item.resolution_status === 'verified' ? 'Human verified' : 'Unverified'}</span></td>`
      : `<td><span class="badge ${item.memory_status === 'available' ? 'badge-resolved' : item.memory_status === 'error' ? 'badge-critical' : ''}">${escapeHtml(item.memory_status || 'pending')}</span></td>`}
    <td>${shortDate(item.created_at)}</td></tr>`).join('');
}

function renderSeverity(counts) {
  const total = Object.values(counts).reduce((sum, value) => sum + value, 0);
  $('#severity-total').textContent = total;
  const colors = { Critical: '#ef4444', High: '#f59e0b', Medium: '#3b82f6', Low: '#10b981' };
  const values = ['Critical', 'High', 'Medium', 'Low'];
  let start = 0;
  const segments = values.map(label => {
    const end = start + (total ? counts[label] / total * 100 : 0);
    const segment = `${colors[label]} ${start}% ${end}%`;
    start = end;
    return segment;
  });
  $('#severity-donut').style.background = total
    ? `conic-gradient(${segments.join(',')})`
    : 'conic-gradient(#20374b 0 100%)';
  $('#severity-legend').innerHTML = values.map(label => `<div class="severity-row"><i style="background:${colors[label]}"></i><span>${label}</span><b>${total ? Math.round(counts[label] / total * 100) : 0}%</b></div>`).join('');
}

function renderTrend(items) {
  const canvas = $('#trend-chart');
  const empty = $('#trend-empty');
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.max(300, rect.width * dpr);
  canvas.height = Math.max(150, rect.height * dpr);
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  const width = canvas.width / dpr, height = canvas.height / dpr;
  const days = Array.from({ length: 14 }, (_, offset) => {
    const date = new Date();
    date.setHours(0, 0, 0, 0);
    date.setDate(date.getDate() - (13 - offset));
    const key = date.toLocaleDateString();
    return { date, key, count: items.filter(item => new Date(item.created_at).toLocaleDateString() === key).length };
  });
  const max = Math.max(4, ...days.map(day => day.count));
  empty.classList.toggle('hidden', items.length > 0);
  const margin = { top: 9, right: 9, bottom: 24, left: 24 };
  const chartWidth = width - margin.left - margin.right, chartHeight = height - margin.top - margin.bottom;
  ctx.strokeStyle = '#1b354a'; ctx.lineWidth = 1;
  ctx.fillStyle = '#7f96aa'; ctx.font = '9px DM Sans';
  for (let i = 0; i <= 3; i++) {
    const y = margin.top + (chartHeight / 3) * i;
    ctx.beginPath(); ctx.moveTo(margin.left, y); ctx.lineTo(width - margin.right, y); ctx.stroke();
    ctx.fillText(String(Math.round(max * (3 - i) / 3)), 2, y + 3);
  }
  const points = days.map((day, i) => ({
    x: margin.left + chartWidth * i / (days.length - 1),
    y: margin.top + chartHeight * (1 - day.count / max),
  }));
  const gradient = ctx.createLinearGradient(0, margin.top, 0, height - margin.bottom);
  gradient.addColorStop(0, '#22d3ee45'); gradient.addColorStop(1, '#22d3ee00');
  ctx.beginPath(); ctx.moveTo(points[0].x, height - margin.bottom);
  points.forEach(point => ctx.lineTo(point.x, point.y));
  ctx.lineTo(points.at(-1).x, height - margin.bottom); ctx.closePath(); ctx.fillStyle = gradient; ctx.fill();
  ctx.beginPath(); points.forEach((point, index) => index ? ctx.lineTo(point.x, point.y) : ctx.moveTo(point.x, point.y));
  ctx.strokeStyle = '#22d3ee'; ctx.lineWidth = 2; ctx.stroke();
  points.forEach(point => { ctx.beginPath(); ctx.arc(point.x, point.y, 2.7, 0, Math.PI * 2); ctx.fillStyle = '#22d3ee'; ctx.fill(); });
  ctx.fillStyle = '#8da2b5';
  [0, 4, 8, 13].forEach(i => ctx.fillText(days[i].date.toLocaleDateString([], { month: 'short', day: 'numeric' }), points[i].x - 13, height - 7));
}

async function refreshDashboard() {
  const [dashboard, health] = await Promise.all([api('/api/dashboard'), api('/api/health')]);
  state.incidents = dashboard.incidents;
  state.filtered = state.incidents;
  state.services = health.integrations;
  $('#stat-total').textContent = dashboard.counts.total;
  $('#stat-active').textContent = dashboard.counts.active;
  $('#stat-resolved').textContent = dashboard.counts.resolved;
  $('#stat-critical').textContent = dashboard.counts.critical;
  $('#incident-table').innerHTML = renderTable(state.incidents.slice(0, 8));
  $('#history-table').innerHTML = renderTable(state.incidents, true);
  $('#incident-empty').classList.toggle('hidden', state.incidents.length > 0);
  $('#history-empty').classList.toggle('hidden', state.incidents.length > 0);
  renderSeverity(dashboard.by_severity);
  renderTrend(state.incidents);
  setIntegrationStatus(health.integrations);
  renderInvestigationList();
  $$('#incident-table tr, #history-table tr').forEach(row => row.addEventListener('click', () => openIncident(row.dataset.incident)));
}

function setIntegrationStatus(services) {
  const connected = services.hindsight_status === 'Connected' && services.gemini_status === 'Connected';
  $('#system-state').textContent = connected ? 'Systems operational' : 'Setup required';
  $('#service-state').textContent = `Gemini ${services.gemini_status || 'Disconnected'} · Hindsight ${services.hindsight_status || 'Disconnected'}`;
  $('#memory-pill').textContent = services.hindsight_status || 'Disconnected';
  $('#memory-pill').classList.toggle('offline', services.hindsight_status !== 'Connected');
  $('#memory-caption').textContent = services.hindsight_status === 'Connected'
    ? 'Hindsight recall and reflect are enabled; only analyst-verified outcomes are promoted as successful resolutions.'
    : 'Configure Hindsight credentials to enable genuine external persistent memory.';
  $('#integration-banner').hidden = connected;
  if (!connected) {
    const disconnected = ['gemini', 'hindsight']
      .filter(provider => services[`${provider}_status`] !== 'Connected')
      .map(provider => `${provider === 'gemini' ? 'Gemini' : 'Hindsight'}: ${services[`${provider}_status`] || 'Disconnected'}`);
    $('#integration-message').textContent = `${disconnected.join(' · ')}. Open Integration Settings to configure and test each connection.`;
  }
}

function renderProviderStatus(provider, details) {
  const badge = $(`#${provider}-status`);
  badge.textContent = details.status;
  badge.className = `provider-status status-${details.status.toLowerCase()}`;
  $(`#${provider}-status-message`).textContent = details.message;
  if (provider === 'gemini') {
    $('#gemini-model').value = details.model || 'gemini-2.5-flash';
    $('#gemini-key-saved').textContent = details.key_saved ? 'A key is saved securely on the server. Leave blank to keep it.' : 'No API key saved.';
  } else {
    $('#hindsight-base-url').value = details.base_url || '';
    $('#hindsight-bank-id').value = details.bank_id || '';
    $('#hindsight-key-saved').textContent = details.api_key_saved ? 'An API key is saved securely on the server. Leave blank to keep it.' : 'No API key saved (a key may be optional for self-hosted Hindsight).';
  }
}

async function loadIntegrationSettings() {
  try {
    const data = await api('/api/integrations/config');
    renderProviderStatus('gemini', data.services.gemini);
    renderProviderStatus('hindsight', data.services.hindsight);
    const note = $('#settings-security-note');
    if (!data.encryption_ready) {
      note.textContent = 'Credential saving is locked: set INTEGRATION_ENCRYPTION_KEY on the server and restart. Without it, credentials cannot be persisted securely.';
      note.classList.remove('ready');
    } else if (!data.settings_password_ready) {
      note.textContent = 'Credential management is locked: set INTEGRATION_SETTINGS_PASSWORD on the server and restart before using Save or Test.';
      note.classList.remove('ready');
    } else {
      note.textContent = 'Encrypted credential storage and settings access control are ready. Secret values are never sent back to this page.';
      note.classList.add('ready');
    }
    $('#settings-save-message').textContent = data.encryption_ready && data.settings_password_ready
      ? 'Saved credentials are encrypted server-side. Test each service to verify it.'
      : 'Configure both server-side setup values before saving.';
    state.services = {
      gemini: data.services.gemini.status === 'Connected',
      hindsight: data.services.hindsight.status === 'Connected',
      gemini_status: data.services.gemini.status,
      hindsight_status: data.services.hindsight.status,
    };
  } catch (error) {
    $('#settings-security-note').textContent = error.message;
    $('#settings-security-note').classList.remove('ready');
    toast(error.message, 'error');
  }
}

async function saveIntegrationSettings() {
  const button = $('#save-settings');
  const password = $('#settings-password').value;
  if (!password) {
    $('#settings-save-message').textContent = 'Enter the server settings access password first.';
    $('#settings-password').focus();
    return;
  }
  button.disabled = true;
  $('#settings-save-message').textContent = 'Saving encrypted configuration…';
  const payload = {
    gemini_api_key: $('#gemini-api-key').value,
    gemini_model: $('#gemini-model').value.trim(),
    clear_gemini_api_key: $('#clear-gemini-key').checked,
    hindsight_base_url: $('#hindsight-base-url').value.trim(),
    hindsight_bank_id: $('#hindsight-bank-id').value.trim(),
    hindsight_api_key: $('#hindsight-api-key').value,
    clear_hindsight_api_key: $('#clear-hindsight-key').checked,
  };
  try {
    const data = await api('/api/integrations/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-Settings-Password': password },
      body: JSON.stringify(payload),
    });
    $('#gemini-api-key').value = '';
    $('#hindsight-api-key').value = '';
    $('#clear-gemini-key').checked = false;
    $('#clear-hindsight-key').checked = false;
    renderProviderStatus('gemini', data.services.gemini);
    renderProviderStatus('hindsight', data.services.hindsight);
    $('#settings-save-message').textContent = 'Configuration encrypted and saved. Run connection tests to verify both providers.';
    await refreshDashboard();
    toast('Integration configuration saved securely. Test each connection to confirm it.', 'success');
  } catch (error) {
    $('#settings-save-message').textContent = error.message;
    toast(error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

async function testIntegration(provider, button) {
  const password = $('#settings-password').value;
  if (!password) {
    $('#settings-save-message').textContent = 'Enter the server settings access password first.';
    $('#settings-password').focus();
    return;
  }
  button.disabled = true;
  const original = button.textContent;
  button.textContent = 'Testing…';
  $(`#${provider}-status`).textContent = 'Disconnected';
  $(`#${provider}-status`).className = 'provider-status status-disconnected';
  $(`#${provider}-status-message`).textContent = `Checking the real ${provider === 'gemini' ? 'Gemini API' : 'Hindsight service and bank'}…`;
  try {
    const result = await api(`/api/integrations/test/${provider}`, {
      method: 'POST',
      headers: { 'X-Settings-Password': password },
    });
    const data = await api('/api/integrations/config');
    renderProviderStatus(provider, data.services[provider]);
    $('#settings-save-message').textContent = result.status === 'Connected'
      ? `${provider === 'gemini' ? 'Gemini' : 'Hindsight'} connection test succeeded.`
      : result.message;
    await refreshDashboard();
  } catch (error) {
    const message = error.message;
    const settingsAccessError = message.includes('Settings password is missing or incorrect')
      || message.includes('Set INTEGRATION_SETTINGS_PASSWORD');
    if (!settingsAccessError) {
      $(`#${provider}-status`).textContent = message.includes('not configured') ? 'Disconnected' : 'Error';
      $(`#${provider}-status`).className = `provider-status status-${message.includes('not configured') ? 'disconnected' : 'error'}`;
      $(`#${provider}-status-message`).textContent = message;
    }
    $('#settings-save-message').textContent = message;
    await refreshDashboard().catch(() => {});
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

function renderInvestigationList() {
  const list = $('#investigation-list');
  if (!list) return;
  list.innerHTML = state.incidents.map(item => `<button class="compact-incident ${state.activeIncident === item.incident_id ? 'selected' : ''}" data-id="${escapeHtml(item.incident_id)}"><b>${escapeHtml(item.title)}</b><span>${escapeHtml(item.incident_id)} · ${escapeHtml(item.severity)} · ${escapeHtml(item.status)}</span></button>`).join('');
  $$('.compact-incident', list).forEach(button => button.addEventListener('click', () => openIncident(button.dataset.id)));
  const select = $('#investigation-select');
  if (select) {
    const previous = select.value;
    select.innerHTML = '<option value="">Select an incident</option>' + state.incidents.map(item => `<option value="${escapeHtml(item.incident_id)}">${escapeHtml(item.incident_id)} · ${escapeHtml(item.title)}</option>`).join('');
    select.value = previous;
  }
}

function listHtml(items) {
  if (!Array.isArray(items) || !items.length) return '<li>No information returned.</li>';
  return items.map(item => `<li>${escapeHtml(typeof item === 'string' ? item : JSON.stringify(item))}</li>`).join('');
}

async function openIncident(id) {
  state.activeIncident = id;
  showView('investigation');
  try {
    const item = await api(`/api/incidents/${encodeURIComponent(id)}`);
    $('#investigation-select').value = id;
    renderInvestigationList();
    const analysis = item.ai_analysis;
    const facts = analysis?.confirmed_facts || [];
    const hypotheses = analysis?.hypotheses || [];
    const steps = analysis?.investigation_steps || item.investigation_steps || [];
    const suggestions = analysis?.possible_resolutions || [];
    const events = (item.history || []).map(event => `<div class="history-event"><b>${escapeHtml(event.event_type.replaceAll('_', ' '))}</b> · ${shortDate(event.created_at)}<div>${escapeHtml(JSON.stringify(event.details))}</div></div>`).join('');
    $('#investigation-detail').innerHTML = `
      <div class="detail-top"><div><h2>${escapeHtml(item.title)}</h2><div class="detail-subtitle">${escapeHtml(item.incident_id)} · ${escapeHtml(item.incident_type)} · ${shortDate(item.created_at)}</div></div><div><span class="badge ${severityClass(item.severity)}">${escapeHtml(item.severity)}</span> ${statusBadge(item)}</div></div>
      <div class="detail-description">${escapeHtml(item.description || 'No description supplied.')}</div>
      ${analysis ? `<p>${escapeHtml(analysis.summary || '')}</p>` : `<div class="caution-note">AI analysis is unavailable for this case. Configure Gemini and request a new investigation to enable it.</div>`}
      <div class="evidence-columns">
       <div class="evidence-card"><h3 class="confirmed-heading">Confirmed facts</h3><ul>${listHtml(facts.length ? facts : item.error_messages || [])}</ul></div>
       <div class="evidence-card"><h3 class="hypothesis-heading">Hypotheses</h3><ul>${listHtml(hypotheses)}</ul></div>
       <div class="evidence-card"><h3>Investigation steps</h3><ul>${listHtml(steps)}</ul></div>
       <div class="evidence-card"><h3>Possible resolutions · require approval</h3><ul>${listHtml(suggestions)}</ul></div>
      </div>
      ${item.resolution_status === 'verified' ? `<div class="caution-note">Verified resolution: ${escapeHtml(item.resolution)}<br>Evidence: ${escapeHtml(item.verification_note)}</div>` : ''}
      <div class="detail-actions">${item.status !== 'Resolved' ? `${!analysis ? '<button class="button button-secondary" id="reinvestigate-button">Run AI investigation</button>' : ''}<button class="button button-secondary" id="status-button">${item.status === 'Open' ? 'Begin investigation' : 'Mark open'}</button><button class="button button-primary" id="resolve-button">Record verified resolution</button>` : ''}</div>
      <h3 style="margin:18px 0 6px;font-size:12px">Incident timeline</h3>${events || '<div class="history-event">No events recorded.</div>'}`;
    $('#reinvestigate-button')?.addEventListener('click', async () => {
      try {
        await api(`/api/incidents/${encodeURIComponent(id)}/investigate`, { method: 'POST' });
        await refreshDashboard();
        toast('AI investigation completed using available Hindsight context.', 'success');
        await openIncident(id);
      } catch (error) { toast(error.message, 'error'); }
    });
    $('#status-button')?.addEventListener('click', async () => {
      const status = item.status === 'Open' ? 'Investigating' : 'Open';
      try { await api(`/api/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status }) }); await refreshDashboard(); await openIncident(id); }
      catch (error) { toast(error.message, 'error'); }
    });
    $('#resolve-button')?.addEventListener('click', () => {
      $('#resolution-form').elements.incident_id.value = id;
      $('#resolution-dialog').showModal();
    });
  } catch (error) { toast(error.message, 'error'); }
}

async function loadMemory() {
  const target = $('#memory-results');
  $('#hindsight-state').textContent = 'Retrieving Hindsight memories…';
  target.innerHTML = '<div class="panel memory-result">Contacting the configured external memory service.</div>';
  try {
    const data = await api('/api/hindsight/history');
    $('#hindsight-state').textContent = `Connected · ${data.memories.length} recalled memories`;
    $('#hindsight-description').textContent = 'Live Hindsight recall results from its external persistent memory bank. Only verified resolutions are marked as successful evidence.';
    target.innerHTML = data.memories.length ? data.memories.map(memory => `<article class="panel memory-result"><span class="memory-type">${escapeHtml(memory.type || 'memory')}</span><p>${escapeHtml(memory.text || JSON.stringify(memory))}</p><small class="quiet-label">${escapeHtml(memory.mentioned_at || memory.context || '')}</small></article>`).join('') : '<div class="panel memory-result">Hindsight returned no matching memories. Resolve and verify incidents to build case knowledge.</div>';
  } catch (error) {
    $('#hindsight-state').textContent = 'Hindsight unavailable';
    $('#hindsight-description').textContent = error.message;
    target.innerHTML = `<div class="panel memory-result">${escapeHtml(error.message)}</div>`;
  }
}

function renderRecommendations() {
  const container = $('#recommendation-list');
  const items = state.incidents.filter(item => item.ai_analysis);
  if (!items.length) {
    container.innerHTML = '<article class="panel empty-state">No AI recommendations are available yet. Configure Gemini, then create an incident to run a real investigation.</article>';
    return;
  }
  container.innerHTML = items.map(item => {
    const analysis = item.ai_analysis;
    const evidence = analysis.memory_evidence || [];
    return `<article class="panel recommendation-card"><div class="recommendation-head"><div><h3>${escapeHtml(item.title)}</h3><div class="quiet-label">${escapeHtml(item.incident_id)} · ${escapeHtml(item.incident_type)}</div></div><span class="badge ${severityClass(item.severity)}">${escapeHtml(item.severity)}</span></div><p>${escapeHtml(analysis.summary)}</p><h4>Hypotheses · unconfirmed</h4><ul>${listHtml(analysis.hypotheses)}</ul><h4>Next investigation steps</h4><ul>${listHtml(analysis.investigation_steps)}</ul><h4>Historical evidence</h4><ul>${listHtml(evidence)}</ul><p class="quiet-label">Possible resolutions are advisory; human approval and verification are required. Hindsight status: ${escapeHtml(item.memory_status)}</p><button class="text-button" data-open-case="${escapeHtml(item.incident_id)}">Open investigation →</button></article>`;
  }).join('');
  $$('[data-open-case]').forEach(button => button.addEventListener('click', () => openIncident(button.dataset.openCase)));
}

function renderAnalytics() {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  state.incidents.forEach(item => { counts[item.severity] = (counts[item.severity] || 0) + 1; });
  const values = [
    ['Total incidents', state.incidents.length],
    ['Active', state.incidents.filter(item => item.status !== 'Resolved').length],
    ['Verified resolutions', state.incidents.filter(item => item.resolution_status === 'verified').length],
    ['AI investigations', state.incidents.filter(item => item.ai_analysis).length],
  ];
  $('.analytics-stats').innerHTML = values.map(([label, count]) => `<article class="stat-card"><div class="stat-label">${label}</div><div class="stat-value">${count}</div><div class="stat-meta">Current local incident records</div></article>`).join('');
  const max = Math.max(1, ...Object.values(counts));
  $('#analytics-severity').innerHTML = Object.entries(counts).map(([label, count]) => `<div class="analytics-row"><span>${label}</span><div class="bar-track"><div class="bar-fill" style="width:${count / max * 100}%;background:${{ Critical: '#ef4444', High: '#f59e0b', Medium: '#3b82f6', Low: '#10b981' }[label]}"></div></div><b>${count}</b></div>`).join('');
}

async function uploadLog(file) {
  if (!file) return;
  const form = new FormData();
  form.append('file', file);
  try {
    const result = await api('/api/logs/analyze', { method: 'POST', body: form });
    state.logAnalysis = result;
    const countCards = Object.entries(result.counts).map(([name, count]) => `<div class="finding-card"><span>${escapeHtml(name.replaceAll('_', ' '))}</span><strong>${count}</strong></div>`).join('');
    const lines = result.findings.length ? result.findings.map(item => `<div class="finding-line"><b>Line ${item.line}</b><span>${escapeHtml(item.text)}</span></div>`).join('') : '<div class="finding-line">No configured pattern matches found. This does not establish that the log is benign.</div>';
    $('#log-results').innerHTML = `<h3>Parsed indicators · ${result.line_count} lines</h3><div class="finding-grid">${countCards}</div><div class="finding-list">${lines}</div><p class="quiet-label">${escapeHtml(result.notice)}</p><button class="button button-secondary" id="use-log-button">Use findings in a new incident</button>`;
    $('#log-results').classList.remove('hidden');
    $('#use-log-button').addEventListener('click', () => {
      showView('new');
      toast('Log indicators are ready to include in a new incident.');
    });
    toast('Log parsed successfully. Contents were not saved.', 'success');
  } catch (error) { toast(error.message, 'error'); }
}

function downloadCsv() {
  const columns = ['incident_id', 'title', 'incident_type', 'severity', 'status', 'resolution_status', 'created_at'];
  const rows = [columns, ...state.incidents.map(item => columns.map(key => item[key] || ''))];
  const csv = rows.map(row => row.map(value => `"${String(value).replaceAll('"', '""')}"`).join(',')).join('\r\n');
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  link.download = 'incident-report.csv'; link.click(); URL.revokeObjectURL(link.href);
}

function fillSampleCase(name) {
  const samples = {
    auth: {
      title: 'Repeated SSH authentication failures',
      incident_type: 'Authentication anomaly',
      severity: 'High',
      description: 'Sample case 1 of 3: a training log shows multiple rejected SSH login attempts. Confirm scope and source with authorized telemetry.',
      error_messages: 'Failed password for demo-account from 192.0.2.18 port 22 ssh2\nFailed password for demo-account from 192.0.2.18 port 22 ssh2',
    },
    service: {
      title: 'Elevated API errors and throttling',
      incident_type: 'Service availability',
      severity: 'Medium',
      description: 'Sample case 2 of 3: a training service log includes HTTP 503 and 429 indicators. Validate impact and correlate with deployment and capacity events.',
      error_messages: 'GET /api/status HTTP 503\nRequest rate limited HTTP 429',
    },
    repeat: {
      title: 'Authentication failures after access change',
      incident_type: 'Authentication anomaly',
      severity: 'High',
      description: 'Sample case 3 of 3: symptoms resemble a prior authentication case. Use Hindsight recall to review verified historical evidence, then confirm current facts independently.',
      error_messages: 'Authentication failed for demo-account from 192.0.2.18',
    },
  };
  const sample = samples[name];
  if (!sample) return;
  const form = $('#incident-form');
  Object.entries(sample).forEach(([key, value]) => { form.elements[key].value = value; });
  state.logAnalysis = null;
  toast('Sample intake loaded. Do not mark an outcome verified without real validation.');
}

document.addEventListener('DOMContentLoaded', async () => {
  const initialView = document.body.dataset.initialView || 'overview';
  $$('.nav-item').forEach(button => button.addEventListener('click', () => showView(button.dataset.view)));
  $$('[data-open-view]').forEach(button => button.addEventListener('click', () => showView(button.dataset.openView)));
  $('#refresh-button').addEventListener('click', () => refreshDashboard().catch(error => toast(error.message, 'error')));
  $('#memory-refresh').addEventListener('click', loadMemory);
  $('#export-button').addEventListener('click', downloadCsv);
  $('#save-settings').addEventListener('click', saveIntegrationSettings);
  $$('[data-test-provider]').forEach(button => button.addEventListener(
    'click',
    () => testIntegration(button.dataset.testProvider, button),
  ));
  $('#investigation-select').addEventListener('change', event => event.target.value && openIncident(event.target.value));
  $('#global-search').addEventListener('input', event => {
    const query = event.target.value.trim().toLowerCase();
    const matches = state.incidents.filter(item => [item.incident_id, item.title, item.incident_type, item.severity].some(value => String(value).toLowerCase().includes(query)));
    if (query) {
      $('#incident-table').innerHTML = renderTable(matches);
      $('#history-table').innerHTML = renderTable(matches, true);
      $$('#incident-table tr, #history-table tr').forEach(row => row.addEventListener('click', () => openIncident(row.dataset.incident)));
      showView('history');
    } else refreshDashboard().catch(error => toast(error.message, 'error'));
  });
  $('#incident-form').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = $('button[type="submit"]', form);
    submit.disabled = true; submit.textContent = 'Creating investigation…';
    const data = new FormData(form);
    const payload = {
      title: data.get('title'), incident_type: data.get('incident_type'), severity: data.get('severity'),
      description: data.get('description'),
      error_messages: String(data.get('error_messages') || '').split('\n').map(line => line.trim()).filter(Boolean),
      log_analysis: state.logAnalysis,
    };
    try {
      const created = await api('/api/incidents', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      form.reset(); state.logAnalysis = null;
      await refreshDashboard();
      toast(created.memory.status === 'available' ? 'Incident recorded; Hindsight recall, reflect, and retain completed.' : `Incident recorded. ${created.memory.error || 'Persistent memory is not configured.'}`, created.memory.status === 'available' ? 'success' : 'error');
      if (created.ai_error) toast(created.ai_error, 'error');
      await openIncident(created.incident_id);
    } catch (error) { toast(error.message, 'error'); }
    finally { submit.disabled = false; submit.innerHTML = 'Create &amp; investigate <span>→</span>'; }
  });
  $('#resolution-form').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const id = data.get('incident_id');
    const submit = $('button[type="submit"]', form);
    submit.disabled = true; submit.textContent = 'Retaining verified outcome…';
    try {
      await api(`/api/incidents/${encodeURIComponent(id)}/resolve`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          root_cause: data.get('root_cause'), resolution: data.get('resolution'),
          verification_note: data.get('verification_note'), verified: data.get('verified') === 'on',
        }),
      });
      $('#resolution-dialog').close(); form.reset();
      await refreshDashboard(); toast('Human-verified resolution retained in Hindsight.', 'success');
      await openIncident(id);
    } catch (error) { toast(error.message, 'error'); }
    finally { submit.disabled = false; submit.textContent = 'Retain & close incident'; }
  });
  $('#close-resolution').addEventListener('click', () => $('#resolution-dialog').close());
  $('#cancel-resolution').addEventListener('click', () => $('#resolution-dialog').close());
  $$('[data-sample]').forEach(button => button.addEventListener('click', () => fillSampleCase(button.dataset.sample)));
  $('#choose-log').addEventListener('click', () => $('#log-file').click());
  $('#log-file').addEventListener('change', event => uploadLog(event.target.files[0]));
  const drop = $('#upload-drop');
  ['dragenter', 'dragover'].forEach(name => drop.addEventListener(name, event => { event.preventDefault(); drop.classList.add('dragover'); }));
  ['dragleave', 'drop'].forEach(name => drop.addEventListener(name, event => { event.preventDefault(); drop.classList.remove('dragover'); }));
  drop.addEventListener('drop', event => uploadLog(event.dataTransfer.files[0]));
  window.addEventListener('popstate', () => {
    showView(window.location.pathname === '/settings' ? 'settings' : 'overview', false);
  });
  showView(initialView, false);
  await refreshDashboard().catch(error => toast(error.message, 'error'));
  window.addEventListener('resize', () => renderTrend(state.incidents));
});
