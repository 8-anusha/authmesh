package main

import "net/http"

// A tiny demo UI for the user-management and audit APIs. It holds no data
// itself: every action calls /api/v1/..., which requires a session and an OPA "allow".
func adminPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(adminHTML))
}

const adminHTML = `<!doctype html>
<meta charset="utf-8"><title>AuthMesh admin</title>
<style>body{font-family:system-ui;margin:2rem;max-width:64rem}td,th{padding:.4rem .8rem;text-align:left;border-bottom:1px solid #ddd}
.bad{color:#b00020;font-weight:600}.small{font-size:.85rem}</style>
<h1>Users</h1>
<p><a href="/">Home</a> &middot; <a href="/auth/logout">Log out</a></p>
<pre id="err"></pre>
<table><thead><tr><th>Username</th><th>Email</th><th>Status</th><th></th></tr></thead><tbody id="rows"></tbody></table>
<h2>Audit log <button onclick="load()">Refresh</button></h2>
<table class="small"><thead><tr><th>Time</th><th>Type</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead><tbody id="audit"></tbody></table>
<script>
function cell(tr, text, bad) {
  const td = document.createElement('td'); td.textContent = text;
  if (bad) td.className = 'bad';
  tr.appendChild(td);
}
async function loadUsers() {
  const err = document.getElementById('err'); err.textContent = '';
  const r = await fetch('/api/v1/users');
  if (!r.ok) { err.textContent = 'HTTP ' + r.status + ' ' + await r.text() + (r.status === 401 ? '\nLog in at /auth/login' : ''); return; }
  const users = await r.json();
  const tb = document.getElementById('rows'); tb.innerHTML = '';
  for (const u of users) {
    const tr = document.createElement('tr');
    cell(tr, u.username); cell(tr, u.email || ''); cell(tr, u.enabled ? 'active' : 'DISABLED', !u.enabled);
    const td = document.createElement('td');
    const b = document.createElement('button');
    b.textContent = u.enabled ? 'Deactivate' : 'Activate';
    b.onclick = async function () {
      const x = await fetch('/api/v1/users/' + encodeURIComponent(u.id) + '/' + (u.enabled ? 'deactivate' : 'activate'), { method: 'POST' });
      if (!x.ok) alert('HTTP ' + x.status + ' ' + await x.text());
      load();
    };
    td.appendChild(b); tr.appendChild(td); tb.appendChild(tr);
  }
}
async function loadAudit() {
  const r = await fetch('/api/v1/audit?limit=30');
  const tb = document.getElementById('audit'); tb.innerHTML = '';
  if (!r.ok) return;
  for (const e of await r.json()) {
    const tr = document.createElement('tr');
    cell(tr, new Date(e.at).toLocaleTimeString()); cell(tr, e.type); cell(tr, e.actor);
    cell(tr, e.action); cell(tr, e.resource_type + ': ' + e.resource);
    cell(tr, e.outcome, e.outcome === 'deny' || e.outcome === 'error' || e.outcome === 'failure');
    tb.appendChild(tr);
  }
}
async function load() { await loadUsers(); await loadAudit(); }
load();
</script>`
