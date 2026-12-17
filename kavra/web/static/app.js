/* Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd) */
const $ = (s) => document.querySelector(s);
let current = null;
const esc = (s) => String(s ?? '').replace(/[&<>"]/g,
  (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.status);
  return data;
}

async function loadMissions() {
  const missions = await api('/api/missions');
  $('#missions').innerHTML = missions.map((m) => `
    <li><button class="ghost" data-open="${m.id}">Open</button>
      <b>${esc(m.name)}</b> — ${esc(m.target)}
      <small>(${esc(m.status)})</small></li>`).join('')
    || '<li>No missions yet.</li>';
  document.querySelectorAll('[data-open]').forEach((b) =>
    b.addEventListener('click', () => openMission(+b.dataset.open)));
}

async function openMission(id) {
  current = id;
  const d = await api(`/api/missions/${id}`);
  $('#detail').hidden = false;
  $('#detail-title').textContent = `${d.mission.name} — ${d.mission.status}`;
  $('#summary').textContent = d.summary;
  $('#report').href = `/api/missions/${id}/report.md`;
  $('#tasks').innerHTML = d.tasks.map((t) =>
    `<li>${esc(t.label)} — <b>${esc(t.status)}</b>
     <small>${esc(t.detail)}</small></li>`).join('') || '<li>Not run yet.</li>';
  $('#findings').innerHTML = d.findings.map((f) => `
    <li><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
      <b>${esc(f.title)}</b> <small>${esc(f.status)}</small>
      <button class="ghost" data-verify="${f.id}">Retest</button>
      <br><small>${esc(f.detail)}<br>${esc(f.evidence)}</small></li>`).join('')
    || '<li>No findings.</li>';
  document.querySelectorAll('[data-verify]').forEach((b) =>
    b.addEventListener('click', async () => {
      await api(`/api/missions/${id}/verify`, { method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ finding_id: +b.dataset.verify }) });
      openMission(id);
    }));
  $('#ledger').innerHTML = d.ledger.map((e) =>
    `<li>[${esc(e.actor)}] ${esc(e.event)} — ${esc(e.detail)}</li>`).join('');
  if (d.mission.status === 'running') setTimeout(() => openMission(id), 1500);
}

$('#create').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const form = new FormData(ev.target);
  const scope = String(form.get('scope') || '').split(',')
    .map((s) => s.trim()).filter(Boolean);
  const { id } = await api('/api/missions', { method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ target: form.get('target'), scope_hosts: scope,
      active_approved: !!form.get('active'),
      allow_private: !!form.get('private') }) });
  await loadMissions();
  openMission(id);
});

$('#run').addEventListener('click', async () => {
  await api(`/api/missions/${current}/run`, { method: 'POST' });
  setTimeout(() => openMission(current), 600);
});

loadMissions();
