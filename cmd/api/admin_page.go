package main

import "net/http"

// A tiny demo UI for the user-management API. It holds no data itself: every
// action calls /api/v1/..., which requires a session and an OPA "allow".
func adminPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(adminHTML))
}

const adminHTML = `<!doctype html>
<meta charset="utf-8"><title>AuthMesh admin</title>
<style>body{font-family:system-ui;margin:2rem;max-width:48rem}td,th{padding:.4rem .8rem;text-align:left;border-bottom:1px solid #ddd}
.off{color:#b00020;font-weight:600}</style>
<h1>Users</h1>
<p><a href="/">Home</a> &middot; <a href="/auth/logout">Log out</a></p>
<pre id="err"></pre>
<table><thead><tr><th>Username</th><th>Email</th><th>Status</th><th></th></tr></thead><tbody id="rows"></tbody></table>
<script>
async function load() {
  const err = document.getElementById('err'); err.textContent = '';
  const r = await fetch('/api/v1/users');
  if (!r.ok) { err.textContent = 'HTTP ' + r.status + ' ' + await r.text() + (r.status === 401 ? '\nLog in at /auth/login' : ''); return; }
  const users = await r.json();
  const tb = document.getElementById('rows'); tb.innerHTML = '';
  for (const u of users) {
    const tr = document.createElement('tr');
    const cells = [u.username, u.email || '', u.enabled ? 'active' : 'DISABLED'];
    cells.forEach(function (v, i) {
      const td = document.createElement('td'); td.textContent = v;
      if (i === 2 && !u.enabled) td.className = 'off';
      tr.appendChild(td);
    });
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
load();
</script>`
