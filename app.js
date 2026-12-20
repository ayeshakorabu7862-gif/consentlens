const app = document.getElementById('app'), side = document.getElementById('side');
let csrf = '', user = null;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = d => new Date(d).toLocaleString();
const toast = m => { const t = document.getElementById('toast'); t.textContent = m; t.classList.add('show'); setTimeout(() => t.classList.remove('show'), 2600); };
async function api(p, method = 'GET', body) {
  const r = await fetch('/api/' + p, {method, headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf}, body: body ? JSON.stringify(body) : undefined, credentials: 'same-origin'});
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && user) { user = null; nav(); }
  if (!r.ok) throw new Error(d.error || 'Request failed');
  return d;
}
const lvl = l => `<span class="pill ${l.split(' ')[0]}">${esc(l)}</span>`;
const sevCls = s => s == null ? 'unk' : s >= 3 ? 'bad' : s == 2 ? 'mid' : 'ok';
const SEV = ['None', 'Low', 'Moderate', 'High', 'Severe'];
const CATS = ['Essential service processing', 'Marketing', 'Personalized advertising', 'Third-party sharing', 'Location collection', 'Analytics'];
const CATHELP = ['Needed to run the service. Cannot be declined.', 'Promotional emails and messages.', 'Ads tailored to your activity.', 'Passing your data to other companies.', 'Collecting where you are.', 'Measuring how the service is used.'];

function nav() {
  const links = user ? [['dashboard','Dashboard'],['analyze','Analyze a policy'],['gap','Gap detector'],['history','History'],['withdraw','Withdrawals'],['learn','Education centre']] : [['','Home'],['learn','Education centre'],['login','Log in'],['register','Create account']];
  if (user && user.role === 'admin') links.push(['admin','Admin']);
  const cur = location.hash.slice(2).split('/')[0];
  side.innerHTML = `<a class="logo" href="#/">ConsentLens</a>` + links.map(([h, t]) => `<a class="nav ${cur === h ? 'on' : ''}" href="#/${h}">${t}</a>`).join('') +
    (user ? `<div class="who">${esc(user.name)}<br>${esc(user.email)}<br><a href="#/" id="lo" style="color:#fff">Log out</a></div>` : '');
  const lo = document.getElementById('lo'); if (lo) lo.onclick = async e => { e.preventDefault(); const r = await api('logout', 'POST', {}); csrf = r.csrf; user = null; location.hash = '#/'; };
}
const AUTH = ['dashboard','analyze','gap','history','withdraw','consent','receipt','results','admin'];
async function route() {
  const [name = '', arg] = location.hash.slice(2).split('/');
  nav();
  if (AUTH.includes(name) && !user) { location.hash = '#/login'; return; }
  const pages = {'': landing, login, register, dashboard, analyze, results, gap, consent, receipt, history, withdraw, learn, admin};
  try { await (pages[name] || landing)(arg); } catch (e) { app.innerHTML = `<div class="card"><h2>Something went wrong</h2><p>${esc(e.message)}</p></div>`; }
  app.focus(); window.scrollTo(0, 0);
}

function landing() {
  app.innerHTML = `<section class="hero"><h1>Understand Before You Agree.</h1><p>ConsentLens reads a privacy policy, terms of service or permission request and shows what data is taken, why, who gets it, how long it is kept and how to take consent back. Every finding points to the sentence it came from.</p>
  <a class="btn" href="#/${user ? 'analyze' : 'register'}">Analyze My Consent</a></section>
  <div class="grid"><div class="card"><h3>How it works</h3><p>Paste text, add what the service says it is for, and get a score out of 100 with the exact sentences behind it. Then choose what you accept, keep a receipt and track any withdrawal.</p></div>
  <div class="card"><h3>What you get</h3><p>Eight scored dimensions, data categories, sharing and retention findings, a check for data that does not match the stated purpose, and a list of what the text never says.</p></div>
  <div class="card"><h3>Why consent needs help</h3><p>Most people click Agree without reading. Consent only means something when you know what is collected, for which purpose and how to withdraw.</p></div>
  <div class="card"><h3>Privacy of this tool</h3><p>Analysis runs on the server you host, with no outside AI service. Never paste passwords, OTPs or card details. Demo choices are not sent to any company.</p></div></div>
  <p class="mut small">A score describes the text, not the company. A high score is a reason to ask questions, not proof of fraud.</p>`;
}
function authForm(kind) {
  const reg = kind === 'register';
  app.innerHTML = `<div class="card" style="max-width:440px"><h2>${reg ? 'Create your account' : 'Log in'}</h2><form id="f" novalidate>
  ${reg ? '<label for="n">Full name</label><input id="n" autocomplete="name">' : ''}<label for="e">Email</label><input id="e" type="email" autocomplete="email">
  <label for="p">Password</label><input id="p" type="password" autocomplete="${reg ? 'new-password' : 'current-password'}">
  ${reg ? '<label for="c">Confirm password</label><input id="c" type="password" autocomplete="new-password"><p class="small mut">At least 8 characters with letters and numbers.</p>' : ''}
  <p class="err" id="er" role="alert"></p><button>${reg ? 'Create account' : 'Log in'}</button></form>
  ${reg ? '' : '<p class="small mut">Demo account: demo@consentlens.test / Demo@1234<br>Admin: admin@consentlens.test / Admin@1234 (synthetic)</p>'}</div>`;
  document.getElementById('f').onsubmit = async ev => {
    ev.preventDefault(); const v = id => (document.getElementById(id) || {}).value;
    try {
      const r = await api(kind, 'POST', reg ? {name: v('n'), email: v('e'), password: v('p'), confirm_password: v('c')} : {email: v('e'), password: v('p')});
      csrf = r.csrf; user = r.user; location.hash = '#/dashboard';
    } catch (e) { document.getElementById('er').textContent = e.message; }
  };
}
const login = () => authForm('login'), register = () => authForm('register');

async function dashboard() {
  const d = await api('dashboard');
  app.innerHTML = `<h1>Welcome back, ${esc(d.name.split(' ')[0])}</h1><div class="grid"><div class="card stat"><b>${d.total_analyses}</b><span>Policies analyzed</span></div>
  <div class="card stat"><b>${d.high_risk}</b><span>High-risk results</span></div><div class="card stat"><b>${d.saved_consents}</b><span>Saved consent records</span></div><div class="card stat"><b>${d.pending_withdrawals}</b><span>Open withdrawal requests</span></div></div>
  <div class="card"><div class="row" style="justify-content:space-between"><h2>Recent analyses</h2><a class="btn" href="#/analyze">Quick analyze</a></div>${analysisTable(d.recent)}</div>`;
}
function analysisTable(rows) {
  if (!rows.length) return '<p class="mut">Nothing analyzed yet. Paste a policy to start.</p>';
  return `<div class="tw"><table><tr><th>Policy</th><th>Score</th><th>Level</th><th>Evidence coverage</th><th>Date</th><th></th></tr>${rows.map(a => `<tr><td>${esc(a.policy_name)}</td><td>${a.risk_score}</td><td>${lvl(a.risk_level)}</td><td>${a.evidence_coverage}%</td><td>${fmt(a.created_at)}</td><td><a href="#/results/${a.id}">Open</a></td></tr>`).join('')}</table></div>`;
}

async function analyze() {
  const s = (await api('samples')).samples;
  app.innerHTML = `<h1>Consent analyzer</h1><div class="card"><div class="row"><label for="sm" style="margin:0">Sample policy</label><select id="sm"><option value="">Choose a sample</option>${s.map(x => `<option value="${x.id}">${esc(x.name)}</option>`).join('')}</select></div>
  <label for="nm">Policy name</label><input id="nm" maxlength="120" placeholder="e.g. Fitness app privacy policy">
  <label for="pu">What does the service say it is for? (used by the gap detector)</label><input id="pu" maxlength="200" placeholder="e.g. hotel rating task, food delivery">
  <label for="tx">Policy, terms, consent message, job agreement or permission request</label><textarea id="tx" maxlength="50000" placeholder="Paste text here"></textarea>
  <div class="row" style="justify-content:space-between"><span class="small mut" id="cc">0 / 50,000</span><span class="row"><button class="ghost" id="cl" type="button">Clear</button><button id="go">Analyze</button></span></div>
  <p class="err" id="er" role="alert"></p><p class="small mut">Do not paste passwords, OTPs or card numbers.</p></div>`;
  const tx = document.getElementById('tx'), cc = () => document.getElementById('cc').textContent = tx.value.length.toLocaleString() + ' / 50,000';
  tx.oninput = cc;
  document.getElementById('sm').onchange = e => { const x = s.find(i => i.id == e.target.value); if (x) { nm.value = x.name; pu.value = x.purpose; tx.value = x.text; cc(); } };
  document.getElementById('cl').onclick = () => { nm.value = pu.value = tx.value = ''; sm.value = ''; cc(); };
  document.getElementById('go').onclick = async ev => {
    const b = ev.target; b.disabled = true; document.getElementById('er').textContent = '';
    try { const r = await api('analyze', 'POST', {text: tx.value, policy_name: nm.value, purpose: pu.value}); showResult(r); }
    catch (e) { document.getElementById('er').textContent = e.message; } finally { b.disabled = false; }
  };
}
const FACT = {sharing: 'Third-party sharing', retention: 'Data retention', withdrawal: 'Withdrawal', purpose: 'Stated purposes'};
function showResult(a) {
  const col = a.score >= 50 ? 'var(--red)' : a.score >= 25 ? 'var(--org)' : 'var(--grn)';
  const dims = a.dims, find = k => dims.find(d => d.key === k);
  app.innerHTML = `<h1>${esc(a.policy_name)}</h1>
  ${a.saved ? '' : '<div class="note">This result is not saved. <a href="#/login">Log in</a> or create an account to keep it.</div>'}
  <div class="card score"><div><div class="big" style="color:${col}">${a.score}<span class="small mut"> / 100</span></div>${lvl(a.level)}</div>
  <div style="flex:1;min-width:240px"><p><b>Evidence coverage: ${a.coverage}%.</b> This is how much of the policy could be assessed. It is not a safety rating. Items the text does not mention are shown as unknown and left out of the score.</p>
  <p class="small mut">${esc(a.note)}</p></div></div>
  <div class="card"><h2>Score breakdown</h2><div class="tw"><table><tr><th>Dimension</th><th>Severity</th><th>Weight</th><th>Why</th></tr>${dims.map(d => `<tr><td>${esc(d.label)}</td><td><span class="pill ${sevCls(d.severity)}">${d.severity == null ? 'UNKNOWN' : SEV[d.severity]}</span></td><td>${d.weight}</td><td>${esc(d.why)}${d.evidence.map(e => `<blockquote>${esc(e)}</blockquote>`).join('')}${d.severity ? `<div class="small mut">Suggestion: ${esc(d.recommendation)}</div>` : ''}</td></tr>`).join('')}</table></div></div>
  <div class="card"><h2>Data categories detected</h2>${Object.keys(a.categories).length ? `<div class="chips">${Object.keys(a.categories).map(c => `<span>${esc(c)}</span>`).join('')}</div>` : '<p class="mut">No specific data categories were named.</p>'}
  <h3>Stated purposes</h3>${a.purposes.length ? a.purposes.map(p => `<blockquote>${esc(p)}</blockquote>`).join('') : '<p class="mut">None stated.</p>'}
  ${['sharing', 'retention', 'withdrawal'].map(k => `<h3>${FACT[k]}: <span class="pill ${sevCls(find(k).severity)}">${esc(a.states[k])}</span></h3>${find(k).evidence.map(e => `<blockquote>${esc(e)}</blockquote>`).join('')}`).join('')}</div>
  ${a.missing.length ? `<div class="card"><h2>Missing or unclear</h2><ul>${a.missing.map(m => `<li>${esc(m)}: not mentioned in the text</li>`).join('')}</ul></div>` : ''}
  <div class="card"><h2>Recommendations</h2>${a.recommendations.length ? `<ul>${a.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p>No concerns raised by the assessed items.</p>'}</div>
  ${gapHtml(a.gaps, a.purpose_given)}
  ${a.saved ? `<div class="row"><a class="btn" href="#/consent/${a.id}">Choose consent settings</a><a class="btn ghost" href="#/analyze">Analyze another</a></div>` : ''}`;
}
function gapHtml(g, purpose) {
  const gr = (t, v) => g.filter(x => v.includes(x.verdict));
  const sec = (t, arr, cls) => `<h3>${t}</h3>` + (arr.length ? arr.map(x => `<p><span class="pill ${x.verdict}">${esc(x.data)}</span> ${esc(x.explanation)}<blockquote>${esc(x.evidence)}</blockquote></p>`).join('') : '<p class="mut">None found.</p>');
  return `<div class="card" id="gap"><h2>Consent gap check</h2><p class="small mut">Purpose used: ${esc(purpose || 'inferred from the text')}. Rules are simple keyword matches, so treat results as prompts to ask questions.</p>${sec('Relevant data', gr(0, ['relevant']))}${sec('Potentially excessive data', gr(0, ['excessive']))}${sec('Critical mismatches', gr(0, ['critical']))}</div>`;
}
async function results(id) { showResult(await api('analyses/' + id)); }
async function gap(id) {
  if (!id) { const l = (await api('analyses')).analyses; if (!l.length) { app.innerHTML = '<h1>Gap detector</h1><div class="card"><p>Analyze a policy first, then its gap check appears here.</p><a class="btn" href="#/analyze">Analyze a policy</a></div>'; return; } id = l[0].id; }
  const [a, l] = await Promise.all([api('analyses/' + id), api('analyses')]);
  app.innerHTML = `<h1>Consent gap detector</h1><div class="card row"><label for="pk" style="margin:0">Analysis</label><select id="pk">${l.analyses.map(x => `<option value="${x.id}" ${x.id == id ? 'selected' : ''}>${esc(x.policy_name)} (${fmt(x.created_at)})</option>`).join('')}</select></div>${gapHtml(a.gaps, a.purpose_given)}`;
  document.getElementById('pk').onchange = e => location.hash = '#/gap/' + e.target.value;
}
async function consent(id) {
  const a = await api('analyses/' + id);
  app.innerHTML = `<h1>Consent manager</h1><div class="note">These choices are saved in ConsentLens as your own record. They are not sent to ${esc(a.policy_name)} or any company. Use the Withdrawals page for contact steps.</div>
  <div class="card"><h2>${esc(a.policy_name)}</h2>${CATS.map((c, i) => `<label class="chk"><input type="checkbox" value="${esc(c)}" ${i == 0 ? 'checked disabled' : ''}><span><b>${c}</b><br><span class="mut small">${CATHELP[i]}</span></span></label>`).join('')}
  <p class="err" id="er" role="alert"></p><button id="sv">Save my choices</button></div>`;
  document.getElementById('sv').onclick = async () => {
    const acc = [CATS[0], ...[...app.querySelectorAll('input:checked:not(:disabled)')].map(i => i.value)];
    try { const r = await api('consent', 'POST', {analysis_id: +id, accepted: acc}); location.hash = '#/receipt/' + r.id; toast('Consent receipt created'); }
    catch (e) { document.getElementById('er').textContent = e.message; }
  };
}
async function receipt(id) {
  const r = await api('consent/' + id);
  app.innerHTML = `<h1>Consent receipt</h1><div class="card receipt"><dl><dt>Receipt ID</dt><dd>${r.receipt_id}</dd><dt>User ID</dt><dd>${r.user_id}</dd><dt>Policy</dt><dd>${esc(r.policy_name)}</dd><dt>Policy version (text hash)</dt><dd>${esc(r.policy_version)}</dd>
  <dt>Date and time</dt><dd>${fmt(r.created_at)}</dd><dt>Accepted</dt><dd>${r.accepted.map(esc).join(', ') || 'None'}</dd><dt>Declined</dt><dd>${r.declined.map(esc).join(', ') || 'None'}</dd><dt>Status</dt><dd>${esc(r.status)}</dd></dl><p class="small mut">${esc(r.note)}</p></div>
  <div class="row noprint"><button onclick="window.print()">Print receipt</button><a class="btn ghost" href="#/history">History</a><a class="btn ghost" href="#/withdraw">Withdraw consent</a></div>`;
}
async function history() {
  const [a, c] = await Promise.all([api('analyses'), api('consent/history')]);
  app.innerHTML = `<h1>History</h1><div class="card"><h2>Analyses</h2>${analysisTable(a.analyses)}</div><div class="card"><h2>Consent decisions</h2>${c.records.length ? `<div class="tw"><table><tr><th>Receipt</th><th>Policy</th><th>Accepted</th><th>Status</th><th>Withdrawal</th><th>Date</th></tr>${c.records.map(r => `<tr><td><a href="#/receipt/${r.id}">${r.receipt_id}</a></td><td>${esc(r.policy_name)}</td><td>${r.accepted.length} of 6</td><td>${esc(r.status)}</td><td>${esc(r.withdrawal_status || 'None')}</td><td>${fmt(r.created_at)}</td></tr>`).join('')}</table></div>` : '<p class="mut">No consent decisions saved yet.</p>'}</div>`;
}
async function withdraw() {
  const [c, w] = await Promise.all([api('consent/history'), api('withdrawals')]);
  app.innerHTML = `<h1>Withdrawal manager</h1><div class="note"><b>A request made here is only a record inside ConsentLens.</b> It does not reach the organization. You must contact them yourself, then update the status below to match what actually happened.</div>
  <div class="card"><h2>New request</h2>${c.records.length ? `<label for="cs">Consent record</label><select id="cs">${c.records.map(r => `<option value="${r.id}">${r.receipt_id} - ${esc(r.policy_name)}</option>`).join('')}</select><div id="cats"></div>
  <label for="rs">Reason (optional)</label><input id="rs" maxlength="500"><p class="err" id="er" role="alert"></p><button id="mk">Create request</button>` : '<p class="mut">Save a consent record first.</p>'}</div>
  <div class="card"><h2>Your requests</h2>${w.withdrawals.length ? w.withdrawals.map(x => `<div style="border-top:1px solid var(--line);padding:10px 0"><b>${esc(x.policy_name)}</b> <span class="mut small">${x.receipt_id}</span> <span class="pill ${x.status == 'Confirmed by organization' ? 'ok' : x.status == 'Rejected' ? 'bad' : 'unk'}">${esc(x.status)}</span>
  <div class="small">Categories: ${x.categories.map(esc).join(', ')}. Updated ${fmt(x.updated_at)}</div><div class="small mut">${x.contact_emails.length ? 'Contact found in the policy: ' + x.contact_emails.map(esc).join(', ') : 'No contact address was found in the policy text. Check the company website or app settings.'}</div>
  <div class="row" style="margin-top:6px">${x.next.map(n => `<button class="${n == 'Cancelled' || n == 'Rejected' ? 'ghost' : ''}" data-id="${x.id}" data-s="${n}">Mark as ${n.toLowerCase()}</button>`).join('')}</div></div>`).join('') : '<p class="mut">No requests yet.</p>'}</div>`;
  const draw = () => { const r = c.records.find(r => r.id == cs.value); cats.innerHTML = r.accepted.slice(1).length ? r.accepted.filter(x => x != CATS[0]).map(x => `<label class="chk"><input type="checkbox" value="${esc(x)}"><span>${esc(x)}</span></label>`).join('') : '<p class="mut">This record has no optional categories left to withdraw.</p>'; };
  if (c.records.length) { cs.onchange = draw; draw(); mk.onclick = async () => { try { await api('withdraw', 'POST', {consent_id: +cs.value, categories: [...cats.querySelectorAll('input:checked')].map(i => i.value), reason: rs.value}); toast('Request recorded'); withdraw(); } catch (e) { er.textContent = e.message; } }; }
  app.querySelectorAll('button[data-s]').forEach(b => b.onclick = async () => { try { await api('withdrawals/' + b.dataset.id, 'PATCH', {status: b.dataset.s}); toast('Status updated'); withdraw(); } catch (e) { toast(e.message); } });
}
const TOPICS = [['Informed consent', 'Agreeing with real understanding of what is collected, why, who gets it and how to say no later. A pre-ticked box or a rushed click is not that.'], ['Personal data', 'Anything that identifies you or can be linked to you: name, phone, location, contacts, device identifiers, ID numbers and financial details.'], ['Third-party sharing', 'Your data going to other companies such as advertisers or analytics firms. Look for who they are and what they may do with it.'], ['Privacy policies', 'Read the sections on collection, purpose, sharing, retention and your rights first. Vague words like "business purposes" deserve a question.'], ['Data retention', 'How long data is kept. A fixed period is clearer than "as long as necessary".'], ['Consent withdrawal', 'You can usually withdraw through settings or an email to the privacy contact. Keep a copy of what you sent and any reply.'], ['Online job scams', 'Warning signs: paying a fee or deposit to start, tasks that need your bank login or OTP, pressure to act now, and requests for ID before any contract.'], ['Safe digital practices', 'Share the minimum, never give OTPs, passwords or PINs to anyone, review app permissions, and use a separate email for sign-ups.']];
function learn() { app.innerHTML = `<h1>Education centre</h1><div class="grid">${TOPICS.map(t => `<div class="card"><h3>${t[0]}</h3><p>${t[1]}</p></div>`).join('')}</div>`; }
async function admin() {
  const [s, sm] = await Promise.all([api('admin/stats'), api('samples')]);
  app.innerHTML = `<h1>Administration</h1><p class="mut">Demonstration data only. All accounts and policies here are synthetic.</p><div class="grid"><div class="card stat"><b>${s.users}</b><span>Users</span></div><div class="card stat"><b>${s.analyses}</b><span>Analyses</span></div><div class="card stat"><b>${s.avg_score}</b><span>Average risk score</span></div><div class="card stat"><b>${s.consents}</b><span>Consent records</span></div></div>
  <div class="card"><h2>Distribution</h2><p>Risk levels: ${Object.entries(s.levels).map(([k, v]) => `${esc(k)} ${v}`).join(', ') || 'none'}<br>Withdrawals: ${Object.entries(s.withdrawals).map(([k, v]) => `${esc(k)} ${v}`).join(', ') || 'none'}</p></div>
  <div class="card"><h2>Sample policies</h2><table>${sm.samples.map(x => `<tr><td>${esc(x.name)}</td><td class="mut small">${esc(x.purpose)}</td><td><button class="ghost" data-d="${x.id}">Delete</button></td></tr>`).join('')}</table>
  <h3 style="margin-top:14px">Add a sample</h3><input id="sn" placeholder="Name"><input id="sp" placeholder="Purpose" style="margin-top:6px"><textarea id="st" style="min-height:90px;margin-top:6px" placeholder="Synthetic policy text"></textarea><p class="err" id="er"></p><button id="sa">Add sample</button></div>
  <div class="card"><h2>Recent analyses (all users)</h2>${s.records.map(r => `<div class="small">${esc(r.user)}: ${esc(r.policy_name)}, ${r.risk_score} ${esc(r.risk_level)}</div>`).join('')}</div>`;
  app.querySelectorAll('[data-d]').forEach(b => b.onclick = async () => { await api('admin/samples/' + b.dataset.d, 'DELETE'); admin(); });
  document.getElementById('sa').onclick = async () => { try { await api('admin/samples', 'POST', {name: sn.value, purpose: sp.value, text: st.value}); admin(); } catch (e) { document.getElementById('er').textContent = e.message; } };
}
window.addEventListener('hashchange', route);
(async () => { const r = await api('csrf'); csrf = r.csrf; user = r.user; route(); })();
