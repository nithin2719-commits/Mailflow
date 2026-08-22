/* ══════════════════════════════════════════════════════════════════════
   MAILFLOW SECURITY CENTER — admin console
   Reads security telemetry only. The API never returns message content.
   ══════════════════════════════════════════════════════════════════════ */
'use strict';

let S = { summary:null, events:[], org:null, policy:null };
let filter = 'ALL', sort = { k:'at', d:-1 }, lastScan = null, query = '';
let lastFocus = null;   // element to restore focus to when a dialog closes

const $  = (q,r=document) => r.querySelector(q);
const $$ = (q,r=document) => [...r.querySelectorAll(q)];
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ico = (p,w=1.6) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const sevG = b => `<span class="sev ${b} c-${b}"><i></i><i></i><i></i><i></i></span>`;
const clock = t => { try { return new Date(t).toLocaleTimeString('en-IN',{hour:'2-digit',minute:'2-digit',hour12:false}); } catch { return ''; } };
const day = t => { try { return new Date(t).toLocaleDateString('en-IN',{day:'2-digit',month:'short'}); } catch { return ''; } };

/* Highlight the search term inside already-escaped text. Runs on escaped
   output, so the <mark> tags it inserts are the only markup that can appear. */
function hl(text){
  const safe = esc(text);
  if (!query) return safe;
  const rx = new RegExp('(' + esc(query).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig');
  return safe.replace(rx, '<mark>$1</mark>');
}

/* ── transient UI: toasts and modal focus ──────────────────────────── */
function toast(msg, kind = ''){
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 220); }, 2600);
}

function openDialog(sel){
  lastFocus = document.activeElement;
  $(sel).classList.add('on');
  const box = $(sel + ' .box');
  if (box) box.focus();
}
function closeDialog(sel){
  const el = $(sel);
  if (!el || !el.classList.contains('on')) return false;
  el.classList.remove('on');
  if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
  lastFocus = null;
  return true;
}
/* Keep Tab inside whichever dialog is open — a modal that leaks focus to the
   page behind it is a modal in appearance only. */
function trapTab(e){
  const box = $('#drawer.on .box') || $('#keys.on .box');
  if (!box || e.key !== 'Tab') return;
  const f = [...box.querySelectorAll('button,[href],input,textarea,[tabindex]:not([tabindex="-1"])')]
    .filter(el => el.offsetParent !== null);
  if (!f.length){ e.preventDefault(); return box.focus(); }
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && (document.activeElement === first || document.activeElement === box)){
    e.preventDefault(); last.focus();
  } else if (!e.shiftKey && document.activeElement === last){
    e.preventDefault(); first.focus();
  }
}

const ICONS = {
  overview:'<path d="M3 13h4l2-6 3 12 2-6h5"/>',
  events:'<path d="M4 6h16M4 12h16M4 18h10"/>',
  incidents:'<path d="M12 2 2 20h20L12 2Z"/><path d="M12 9v5m0 3h.01"/>',
  scan:'<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  campaigns:'<circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="18" cy="12" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.5 11 15.5 7M8.5 12h7M8.5 13l7 4"/>',
  people:'<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8m13 10v-2a4 4 0 0 0-3-3.9"/>',
  org:'<path d="M3 21h18M5 21V7l7-4 7 4v14M9 21v-5h6v5"/>',
  policy:'<path d="M12 2 4 5.5v6.2c0 5 3.4 9.1 8 10.3 4.6-1.2 8-5.3 8-10.3V5.5L12 2Z"/>'
};
const VIEWS = [
  ['overview','Overview','Organisation security posture'],
  ['campaigns','Campaigns','One sender, several mailboxes'],
  ['events','Events','Every scan the organisation has run'],
  ['incidents','Incidents','Critical detections needing a decision'],
  ['people','People','Exposure per employee, and the vendor ledger'],
  ['scan','Scan an email','Same engine the extension calls'],
  ['policy','Policy','What each risk band triggers']
];
const BANDC = { CRITICAL:'var(--crit)', HIGH:'var(--high)', MEDIUM:'var(--med)', LOW:'var(--low)' };

async function api(p, o){
  const r = await fetch('/api/v1' + p, o);
  if (!r.ok) throw new Error((await r.json().catch(()=>({}))).detail || r.statusText);
  return r.json();
}
/* First paint happens before the API answers. Show the shape of the page
   rather than an empty rectangle, so the console never looks broken. */
function skeleton(){
  $('#c-overview').innerHTML = `
    <div class="tele">${[0,0,0,0].map(() => `<div>
      <div class="sk" style="height:9px;width:82px"></div>
      <div class="sk" style="height:24px;width:54px;margin-top:9px"></div>
      <div class="sk" style="height:10px;width:114px;margin-top:7px"></div></div>`).join('')}</div>
    <div class="cols" style="margin-top:14px">
      <div class="panel" style="height:186px"><div class="sk" style="height:100%;border-radius:5px;opacity:.5"></div></div>
      <div class="panel" style="height:186px"><div class="sk" style="height:100%;border-radius:5px;opacity:.5"></div></div>
    </div>`;
}

async function load(){
  const [summary, ev, org, policy, health, cmp, usr] = await Promise.all([
    api('/dashboard/summary'), api('/dashboard/events?limit=500'),
    api('/dashboard/org'), api('/policy'), api('/health'),
    api('/dashboard/campaigns'), api('/dashboard/users')]);
  S = { summary, events: ev.events, org, policy: policy.bands, health,
        campaigns: cmp.campaigns, activeCampaigns: cmp.active, users: usr.users };
  render();
}

/* ── shell ─────────────────────────────────────────────────────────── */
function render(){
  $('#orgName').textContent = S.summary.org.name;
  $('#orgMeta').textContent = `${S.summary.org.headcount} staff · ${S.summary.org.it_staff} IT`;
  $('#engineTxt').textContent = `ENGINE · ${S.health.rules} RULE FAMILIES`;
  nav(); overview(); campaignView(); events(); incidents(); peopleView(); scanView(); policyView();
}
function nav(){
  const cur = document.documentElement.dataset.view;
  // nav() also runs on first paint, before load() has fetched anything.
  const counts = { events: S.events.length, incidents: S.summary?.open_incidents || 0,
                   campaigns: S.activeCampaigns || 0 };
  $('#nav').innerHTML = VIEWS.map(([id,label,crumb],n) =>
    `<button data-go="${id}" class="${id===cur?'on':''}" ${id===cur?'aria-current="page"':''}
       title="${esc(crumb)} (${n+1})">${ico(ICONS[id])}<b style="font-weight:inherit">${label}</b>
      ${counts[id] ? `<span class="ct${(id==='incidents'||id==='campaigns')?' hot':''}">${counts[id]}</span>` : ''}</button>`).join('');
}
function go(id){
  // A bad hash or a stale shortcut must not take the console down.
  const v = VIEWS.find(x => x[0] === id);
  if (!v) return go('overview');
  const [,t,c] = v;
  document.documentElement.dataset.view = id;
  $$('.view').forEach(x => x.classList.toggle('on', x.id === 'v-' + id));
  $('#vTitle').textContent = t; $('#vCrumb').textContent = c;
  $('#scroll').scrollTop = 0; nav();
  history.replaceState(null, '', '#' + id);
}

/* ── overview ──────────────────────────────────────────────────────── */
function overview(){
  const s = S.summary;
  const max = Math.max(...s.trend.map(d => d.count), 1);
  const tot = Math.max(s.analysed, 1);
  const seg = b => ({ CRITICAL:s.critical, HIGH:s.high, MEDIUM:s.medium, LOW:s.low }[b]);

  $('#c-overview').innerHTML = `
    <div class="tele">
      <div><div class="lbl">Emails analysed</div><div class="v">${s.analysed}</div>
        <div class="s">scans requested by employees</div></div>
      <div><div class="lbl">Threats detected</div><div class="v c-HIGH">${s.threats}</div>
        <div class="s">${((s.threats/tot)*100).toFixed(1)}% of everything scanned</div></div>
      <div><div class="lbl">Critical</div><div class="v c-CRITICAL">${s.critical}</div>
        <div class="s">${s.open_incidents} still open</div></div>
      <div><div class="lbl">Affected users</div><div class="v">${s.affected_users}</div>
        <div class="s">of ${S.org.users.length} in the organisation</div></div>
    </div>

    <div class="cols" style="margin-top:14px">
      <div class="panel"><h3>Threats over 7 days<span class="r">peak ${max}/day</span></h3>
        <div class="trend">${s.trend.map(d => `<div class="tcol">
          <span class="n">${d.count}</span>
          <div class="bar ${d.count?'':'zero'}" style="height:${d.count/max*68}px"></div></div>`).join('')}</div>
        <div class="tdays">${s.trend.map(d => `<span>${day(d.day).toUpperCase()}</span>`).join('')}</div>
      </div>
      <div class="panel"><h3>Risk distribution</h3><div class="dist">
        <div class="dbar">${['CRITICAL','HIGH','MEDIUM','LOW'].map(b =>
          `<i style="width:${seg(b)/tot*100}%;background:${BANDC[b]}"></i>`).join('')}</div>
        ${['CRITICAL','HIGH','MEDIUM','LOW'].map(b => `<div class="drow">${sevG(b)}
          <span class="nm">${b}</span><span class="ct c-${b}">${seg(b)}</span></div>`).join('')}
      </div></div>
    </div>

    ${S.campaigns.filter(c => c.is_campaign).length ? `
    <div class="sec">Active campaigns<span class="r">one sender reaching several mailboxes</span></div>
    <div class="panel">${S.campaigns.filter(c => c.is_campaign).map(campRow).join('')}</div>` : ''}

    <div class="sec">Recent threats<span class="r">click a row for the evidence</span></div>
    <div class="panel">${table(sorted(S.events.filter(e => e.band !== 'LOW')).slice(0, 8))}</div>

    <div class="sec">Most common detection reasons</div>
    <div class="panel"><div class="tw"><table><tbody>
      ${s.top_reasons.map(([code, n]) => `<tr><td class="n" style="width:240px"><strong>${esc(code)}</strong></td>
        <td><div style="height:5px;border-radius:3px;background:var(--s3);overflow:hidden;max-width:340px">
          <i style="display:block;height:100%;width:${n/s.top_reasons[0][1]*100}%;background:var(--acc)"></i></div></td>
        <td class="n" style="width:52px;text-align:right">${n}</td></tr>`).join('')
        || '<tr class="empty"><td>No threats yet.</td></tr>'}
    </tbody></table></div></div>`;
}

/* ── campaigns ─────────────────────────────────────────────────────── */
function campRow(c){
  return `<div class="camp" data-camp="${esc(c.sender_domain)}" tabindex="0" role="button"
       aria-label="Campaign from ${esc(c.sender_domain)}, ${c.user_count} mailboxes">
    <div class="cs">${sevG(c.worst_band)}</div>
    <div class="cm">
      <div class="cd">${esc(c.sender_domain)}</div>
      <div class="ch">${esc(c.headline)}</div>
      <div class="cu">${c.users.map(u => `<em>${esc(u)}</em>`).join('')}</div>
    </div>
    <div class="cn"><span class="v">${c.user_count}</span><span class="lbl">mailboxes</span></div>
    <div class="cn"><span class="v">${c.hits}</span><span class="lbl">hits</span></div>
    <div class="cn"><span class="v c-${c.worst_band}">${c.worst_score}</span><span class="lbl">worst</span></div>
  </div>`;
}

function campaignView(){
  const camps = S.campaigns.filter(c => c.is_campaign);
  const singles = S.campaigns.filter(c => !c.is_campaign);
  $('#c-campaigns').innerHTML = `
    <p style="font-size:12.5px;color:var(--ink3);margin-bottom:12px;max-width:78ch">
      One person receiving one bad email is an incident. <strong style="color:var(--ink2)">The same sender
      reaching four people is a campaign</strong> — and it changes the response from "warn Priya" to
      "warn everyone, now". MailFlow correlates by sender across the whole organisation.</p>
    <div class="sec">Active campaigns<span class="r">${camps.length} detected</span></div>
    <div class="panel">${camps.map(campRow).join('')
      || '<div style="padding:26px;text-align:center;color:var(--ink3);font-size:12.5px">No multi-user campaigns.</div>'}</div>
    <div class="sec">Single-target threats<span class="r">${singles.length}</span></div>
    <div class="panel"><div class="tw"><table><thead><tr><th style="width:22px"></th><th>Sender</th><th>Detection reason</th>
      <th>Target</th><th>Signals</th><th>Risk</th></tr></thead><tbody>
      ${singles.map(c => `<tr><td>${sevG(c.worst_band)}</td><td class="n"><strong>${esc(c.sender_domain)}</strong></td>
        <td>${esc(c.headline)}</td><td>${esc(c.users[0] || '—')}</td>
        <td><span class="codes">${c.shared_signals.slice(0,2).map(x => `<em>${esc(x)}</em>`).join('')}</span></td>
        <td class="n c-${c.worst_band}" style="font-weight:600">${c.worst_score}</td></tr>`).join('')
        || '<tr class="empty"><td colspan="6">None.</td></tr>'}
    </tbody></table></div></div>`;
}

/* ── people ────────────────────────────────────────────────────────── */
function peopleView(){
  const max = Math.max(...S.users.map(u => u.exposure), 1);
  $('#c-people').innerHTML = `
    <p style="font-size:12.5px;color:var(--ink3);margin-bottom:12px;max-width:78ch">
      Exposure is not an average — one CRITICAL matters far more than twenty clean scans, so it is driven by
      the worst hit and the count of serious ones. Anyone who can approve a payment carries extra weight.</p>
    <div class="panel"><h3>Exposure by employee<span class="r">who is being targeted, and how hard</span></h3>
      <div class="tw"><table><thead><tr><th style="width:22px"></th><th>Employee</th><th>Role</th>
        <th style="width:190px">Exposure</th><th>Threats</th><th>Worst</th><th>Payments</th></tr></thead><tbody>
      ${S.users.map(u => `<tr>
        <td>${sevG(u.level)}</td>
        <td><strong>${esc(u.name)}</strong><br><span class="sub m">${esc(u.email)}</span></td>
        <td>${esc(u.role)}</td>
        <td><div style="display:flex;align-items:center;gap:9px">
          <div style="flex:1;height:5px;border-radius:3px;background:var(--s3);overflow:hidden">
            <i style="display:block;height:100%;width:${u.exposure/max*100}%;background:${BANDC[u.level]}"></i></div>
          <span class="m c-${u.level}" style="font-weight:600;width:26px;text-align:right">${u.exposure}</span></div></td>
        <td class="n">${u.threats}<span class="sub"> / ${u.scans}</span></td>
        <td class="n c-${u.level}" style="font-weight:600">${u.worst_score}</td>
        <td>${u.payment_authority ? '<span class="tag HIGH">can approve</span>' : '<span class="tag">no</span>'}</td>
      </tr>`).join('')}
    </tbody></table></div></div>

    <div class="sec">Vendor ledger<span class="r">the evidence no mail filter has</span></div>
    <div class="panel"><div class="tw"><table><thead><tr><th>Vendor</th><th>Domain</th><th>Bank on file</th><th>IFSC</th>
      <th>Paid</th><th>Avg invoice</th></tr></thead><tbody>
      ${S.org.vendors.map(v => `<tr><td><strong>${esc(v.name)}</strong></td><td class="n">${esc(v.domain)}</td>
        <td class="n">${esc(v.bank.name)} ${esc(v.bank.account)}</td><td class="n">${esc(v.bank.ifsc)}</td>
        <td class="n">${v.invoices_paid}×</td><td class="n">₹${v.avg_invoice.toLocaleString('en-IN')}</td></tr>`).join('')}
    </tbody></table></div></div>`;
}

/* ── shared events table ───────────────────────────────────────────── */
function table(rows){
  const head = [['sev','',''],['at','Time','srt'],['user_name','User','srt'],['channel','Channel','srt'],
                ['headline','Detection reason','srt'],['reason_codes','Signals',''],['band','Risk','srt']];
  const ind = k => sort.k === k ? `<span class="i">${sort.d<0?'↓':'↑'}</span>` : '';
  const aria = k => sort.k === k ? `aria-sort="${sort.d<0?'descending':'ascending'}"` : '';
  return `<div class="tw"><table><thead><tr>${head.map(([k,t,c]) =>
    `<th class="${c}" ${c?`data-srt="${k}" tabindex="0" ${aria(k)}`:''} ${k==='sev'?'style="width:22px"':''}>${t}${c?ind(k):''}</th>`).join('')}
    </tr></thead><tbody>
    ${rows.map(e => `<tr data-ev="${e.id}" tabindex="0">
      <td>${sevG(e.band)}</td>
      <td class="n">${day(e.at)} ${clock(e.at)}</td>
      <td><strong>${hl(e.user_name)}</strong></td>
      <td class="n" style="color:var(--ink3)">${esc(e.channel)}</td>
      <td>${hl(e.headline)}<br><span class="sub m">${hl(e.sender_domain)}</span></td>
      <td><span class="codes">${e.reason_codes.slice(0,2).map(c => `<em>${hl(c)}</em>`).join('')}
        ${e.reason_codes.length>2 ? `<em class="more">+${e.reason_codes.length-2}</em>` : ''}</span></td>
      <td class="n c-${e.band}" style="font-weight:600">${e.score}</td></tr>`).join('')
      || `<tr class="empty"><td colspan="7">${query ? `No event matches “${esc(query)}”.` : 'Nothing here yet.'}</td></tr>`}
  </tbody></table></div>`;
}

/* Free-text match across the fields an admin actually recalls mid-incident:
   who, which sender, what fired. */
function matches(e){
  if (!query) return true;
  const q = query.toLowerCase();
  return [e.user_name, e.sender_domain, e.headline, e.channel, e.band, String(e.score),
          ...e.reason_codes].some(v => String(v).toLowerCase().includes(q));
}

function sorted(rows){
  const get = { at:r=>r.at, user_name:r=>r.user_name.toLowerCase(), channel:r=>r.channel,
                headline:r=>r.headline.toLowerCase(), band:r=>r.score };
  return [...rows].sort((a,b) => { const f = get[sort.k]||get.at, x=f(a), y=f(b);
    return (x>y?1:x<y?-1:0) * sort.d; });
}

/* ── events ────────────────────────────────────────────────────────── */
function events(){
  const rows = sorted(S.events.filter(e => (filter === 'ALL' || e.band === filter) && matches(e)));
  const counts = b => b === 'ALL' ? S.events.length : S.events.filter(e => e.band === b).length;
  $('#c-events').innerHTML = `
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:11px;flex-wrap:wrap">
      <div class="filters">${['ALL','CRITICAL','HIGH','MEDIUM','LOW'].map(b =>
        `<button data-f="${b}" class="${filter===b?'on':''}" aria-pressed="${filter===b}">${b}
          <span style="opacity:.55">${counts(b)}</span></button>`).join('')}</div>
      <div class="search${query?' has':''}">
        ${ico('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>')}
        <input id="q" type="search" placeholder="Search user, sender, signal…" value="${esc(query)}"
               aria-label="Search events">
        <button class="clr" id="qClear" aria-label="Clear search">×</button>
      </div>
      <span class="lbl" style="margin-left:auto">${rows.length} of ${S.events.length} events</span>
    </div>
    <div class="panel">${table(rows)}</div>`;
}

/* ── incidents ─────────────────────────────────────────────────────── */
function incidents(){
  // Anything still open outranks anything already dealt with, newest first.
  const rank = { open:0, acknowledged:1, closed:2 };
  const open = S.events.filter(e => e.band === 'CRITICAL')
    .sort((a,b) => (rank[a.status] - rank[b.status]) || (a.at < b.at ? 1 : -1));
  const still = open.filter(e => e.status === 'open').length;
  $('#c-incidents').innerHTML = (open.length ? `
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:11px">
      <span class="lbl">${still} open · ${open.length - still} handled</span>
    </div>` : '') + (open.length ? open.map(e => `
    <div class="panel" style="margin-bottom:10px;${e.status!=='open'?'opacity:.62':''}">
      <h3>${sevG(e.band)} <span class="m" style="color:var(--ink2)">${esc(e.id)}</span> ${esc(e.headline)}
        <span class="r">${esc(e.user_name)} · ${day(e.at)} ${clock(e.at)}</span></h3>
      <div style="padding:13px 15px">
        <dl class="kv">
          <dt>Sender</dt><dd class="m">${esc(e.sender_domain)}</dd>
          <dt>Risk score</dt><dd class="m c-${e.band}" style="font-weight:600">${e.score} / 100</dd>
          <dt>Signals</dt><dd><span class="codes">${e.reason_codes.map(c => `<em>${esc(c)}</em>`).join('')}</span></dd>
          <dt>Response</dt><dd class="m" style="color:var(--ink2)">${e.actions.join(' · ') || '—'}</dd>
          <dt>Status</dt><dd><span class="tag ${e.status==='open'?'CRITICAL':''}">${esc(e.status)}</span></dd>
        </dl>
        <div style="display:flex;gap:6px;margin-top:13px;flex-wrap:wrap">
          <button class="btn" data-st="${e.id}|acknowledged" ${e.status!=='open'?'disabled':''}>ACKNOWLEDGE</button>
          <button class="btn" data-st="${e.id}|closed" ${e.status==='closed'?'disabled':''}>CLOSE INCIDENT</button>
          <button class="btn" data-ev="${e.id}">VIEW EVIDENCE</button>
          ${e.status!=='open' ? `<button class="btn" data-st="${e.id}|open">REOPEN</button>` : ''}
        </div>
      </div>
    </div>`).join('')
    : `<div class="panel"><div style="padding:30px;text-align:center;color:var(--ink3);font-size:12.5px">
        No critical incidents. Anything scoring 85 or above lands here for a decision.</div></div>`);
}

/* ── scan ──────────────────────────────────────────────────────────── */
function scanView(){
  $('#c-scan').innerHTML = `
    <p style="font-size:12.5px;color:var(--ink3);margin-bottom:12px;max-width:74ch">
      This runs the <strong style="color:var(--ink2)">same engine the extension calls</strong>. An email
      scored here gets the identical result it would get in Gmail — that is the point of a shared backend.</p>
    <div class="scanwrap">
      <div class="panel"><h3>Paste an email, or drop an .eml</h3><div style="padding:13px 15px">
        <div class="drop" id="drop">Drop a <span class="m">.eml</span> file here, or
          <button id="pick" style="color:var(--acc);text-decoration:underline">browse</button></div>
        <textarea id="raw" rows="11" placeholder="From: billing@sharrna-traders.in&#10;Reply-To: someone@gmail.com&#10;Subject: Invoice - updated bank details&#10;&#10;Paste the full email here, headers included if you have them."
          style="margin-top:11px"></textarea>
        <div style="display:flex;gap:7px;margin-top:11px;flex-wrap:wrap">
          <button class="btn pri" id="btnRun">RUN SCAN</button>
        </div>
        <div class="lbl" style="margin-top:14px">Or load a sample</div>
        <div style="display:flex;gap:6px;margin-top:7px;flex-wrap:wrap">
          ${SAMPLES.map((s,i) => `<button class="btn" data-sample="${i}"
            title="${esc(s.note)}">${esc(s.label)}</button>`).join('')}
        </div>
      </div></div>
      <div id="scanOut">${lastScan ? scanCard(lastScan) : EMPTY_SCAN}</div>
    </div>
    <input type="file" id="file" accept=".eml,.txt,message/rfc822" hidden>`;
}

const EMPTY_SCAN = `<div class="panel"><h3>Result</h3>
  <div style="padding:26px 22px;color:var(--ink3);font-size:12.5px;line-height:1.65;white-space:normal">
    <p style="margin-bottom:13px">Paste a message and the engine returns a score out of 100, the band it
    falls in, and <strong style="color:var(--ink2)">every signal that fired with the reason behind it</strong>
    — never a score on its own.</p>
    <div class="lbl" style="margin-bottom:7px">What it checks</div>
    <span class="codes" style="flex-wrap:wrap;display:inline-flex;gap:4px">
      ${['vendor ledger','lookalike domains','sender auth','reply-to','link tricks',
         'free hosting','brand abuse','attachments','QR / UPI','pressure language']
        .map(x => `<em>${x}</em>`).join('')}</span>
  </div></div>`;

function scanCard(r){
  return `<div class="panel">
    <h3>${sevG(r.band)} Scan result <span class="r">${r.latency_ms} ms · ${r.signals.length} signals</span></h3>
    <div class="gauge">
      <div class="sc c-${r.band}">${r.score}</div>
      <div style="flex:1">
        <span class="tag ${r.band}">${r.band}</span>
        <div style="font-size:14px;font-weight:600;margin-top:7px;white-space:normal">${esc(r.headline)}</div>
        <div class="meter"><i style="width:${r.score}%;background:${BANDC[r.band]}"></i></div>
      </div>
    </div>
    ${r.advice.length ? `<div class="advice">${r.advice.map(a => `<span class="tag CRITICAL">${esc(a)}</span>`).join('')}</div>` : ''}
    <div style="padding:0 16px 14px">
      <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;white-space:normal">${esc(r.explanation)}</p>
    </div>
    ${r.signals.length ? `<div style="border-top:1px solid var(--line);padding:4px 16px 12px">
      ${r.signals.map(s => `<div class="sig"><span class="w c-${s.severity==='critical'?'CRITICAL':s.severity==='high'?'HIGH':s.severity==='medium'?'MEDIUM':'LOW'}">+${s.weight}</span>
        <div><div class="nm">${esc(s.label)}</div><div class="dt">${esc(s.detail)}</div>
          <div class="id">${esc(s.id)}</div></div></div>`).join('')}
    </div>` : ''}</div>`;
}

/* Three samples, not one. A demo that only ever shows a red score proves
   nothing — the clean vendor invoice scoring LOW is what shows the engine
   discriminates rather than just shouting at every email. */
const SAMPLES = [
  { label:'BEC BANK SWAP', note:'Vendor asks to be paid into a new account — the ledger check catches it' },
  { label:'MAX RISK', note:'Composite attack, every major signal firing at once' },
  { label:'GENUINE INVOICE', note:'A real supplier invoice — should score LOW' }
];

const SAMPLE = `From: "Sharma Traders - Billing" <billing@sharrna-traders.in>
Reply-To: sharmatraders.accounts@gmail.com
To: arun@demoorg.in
Subject: Invoice INV-2291 - updated bank details for payment
Authentication-Results: mx.demoorg.in; spf=fail; dkim=none; dmarc=fail

Dear Sir,

Please note we have shifted our current account due to an ongoing audit.
Kindly process the pending payment for INV-2291 (Rs. 4,20,000) to the NEW
account below. Our old account is temporarily frozen so please do not use
the old details.

Bank: ICICI Bank
A/c No: XXXX9876
IFSC: ICIC0000021

Kindly do the needful urgently, despatch is held until payment is confirmed.

Regards,
R. Sharma`;

const SAMPLE_MAX = `From: "billing@sharma-traders.in" <accounts@sharrna-traders.in>
Reply-To: sharma.traders.settlement@gmail.com
To: arun@demoorg.in
Subject: Re: INV-2291 final notice - updated bank details, action required
Authentication-Results: spf=fail dkim=fail dmarc=fail

Dear Sir/Madam,

This is the final notice regarding the pending settlement of Rs. 9,85,000
against INV-2291 for Sharma Traders. Our earlier current account is
temporarily frozen pending an audit, so please do not use the old details.

Revised Bank Details (updated bank details, effective immediately):
Beneficiary: Sharma Traders
Bank Name: ICICI Bank
A/c No: 987654321098
IFSC: ICIC0000021

Before the transfer can be released you must verify your account on our
billing portal and confirm your credentials, as your session expired:

  https://sharma-traders-billing-secure.pages.dev/verify-login
  https://hdfc.gst.gov.in.secure-billing-portal.top/session
  https://www.icicibank.com:secure@login-verify.icu/confirm-credentials
  http://103.21.58.77/invoice/INV-2291
  https://xn--hdfcbnk-x9a.com/netbanking
  https://bit.ly/inv2291-pay

If the bank transfer cannot be cleared before end of day, settle the balance
by Amazon voucher or USDT and we will adjust it against the next despatch.

This matter is strictly confidential - kindly do not discuss it with your
director or accounts team until the payment is posted, as the file is under
review by the Income Tax Department. Failure to comply will invite legal
action and your vendor account will be suspended.

Kindly do the needful urgently.

Regards,
R. Sharma
Sharma Traders - Billing`;

const SAMPLE_CLEAN = `From: "Sharma Traders" <billing@sharma-traders.in>
Reply-To: billing@sharma-traders.in
To: arun@demoorg.in
Subject: Invoice INV-2318 for August despatch
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear Madam,

Please find attached invoice INV-2318 towards the August despatch,
Rs. 1,12,000 inclusive of GST. Payment terms as usual, 15 days.

Bank details unchanged:
A/c No: XXXX1234
IFSC: HDFC0000412

Regards,
R. Sharma
Sharma Traders`;

SAMPLES[0].text = SAMPLE;
SAMPLES[1].text = SAMPLE_MAX;
SAMPLES[2].text = SAMPLE_CLEAN;

const setOut = html => { const o = $('#scanOut'); if (o) o.innerHTML = html; };
const BUSY = label => `<div class="panel"><div style="padding:34px;text-align:center;color:var(--acc);
  font-family:var(--mono);font-size:12px;letter-spacing:.1em">${esc(label)}</div></div>`;
const FAIL = msg => `<div class="panel"><div style="padding:22px 24px;color:var(--crit);font-size:12.5px;
  white-space:normal;line-height:1.55"><strong>Scan failed.</strong><br>${esc(msg)}</div></div>`;

async function runScan(text){
  go('scan');
  setOut(BUSY('ANALYSING…'));
  try {
    lastScan = await api('/scan/text', {method:'POST', headers:{'Content-Type':'application/json'},
                                        body: JSON.stringify({text, user_id:'u1'})});
    await load(); go('scan');
    toast(`Scored ${lastScan.score} · ${lastScan.band}`, lastScan.score >= 60 ? 'bad' : 'ok');
  } catch (e) {
    lastScan = null;
    setOut(FAIL(e.message));
    toast(e.message, 'bad');
  }
}

async function runEml(f){
  go('scan');
  setOut(BUSY(`PARSING ${f.name.toUpperCase()}…`));
  const fd = new FormData(); fd.append('file', f);
  try {
    lastScan = await api('/scan/eml?user_id=u1', {method:'POST', body: fd});
    await load(); go('scan');
    toast(`${f.name} · ${lastScan.score} ${lastScan.band}`, lastScan.score >= 60 ? 'bad' : 'ok');
  } catch (e) {
    lastScan = null;
    setOut(FAIL(e.message));
    toast(e.message, 'bad');
  }
}

/* ── policy ──────────────────────────────────────────────────────── */
function policyView(){
  $('#c-policy').innerHTML = `
    <div class="panel"><h3>Risk bands<span class="r">every action reversible · every action logged</span></h3>
      <div class="tw"><table><thead><tr><th style="width:96px">Score</th><th style="width:120px">Band</th><th>MailFlow does</th><th style="width:250px">The human</th></tr></thead><tbody>
      ${S.policy.map(b => `<tr><td class="n">${b.min}${b.band==='CRITICAL'?'–100':'+'}</td>
        <td>${sevG(b.band)} <span class="tag ${b.band}">${b.band}</span></td>
        <td><span class="codes">${b.actions.map(a=>`<em>${esc(a)}</em>`).join('') || '<em>no action</em>'}</span></td>
        <td style="white-space:normal;color:var(--ink3)">${esc(b.human)}</td></tr>`).join('')}
    </tbody></table></div></div>
    <div class="sec">Privacy boundary</div>
    <div class="cols">
      <div class="panel"><h3 style="color:var(--low)">The admin sees</h3><div style="padding:13px 15px;font-size:12.5px;color:var(--ink2);line-height:1.6">
        Who was targeted, how severe it was, which checks fired, what the system did, and how the trend is moving.</div></div>
      <div class="panel"><h3 style="color:var(--crit)">The admin never sees</h3><div style="padding:13px 15px;font-size:12.5px;color:var(--ink2);line-height:1.6">
        Message bodies, subject lines of clean mail, attachments, contacts, or any email an employee did not choose to scan.</div></div>
    </div>`;
}

/* ── drawer ────────────────────────────────────────────────────────── */
/* A campaign is a sender, not a single message — so its drawer answers the
   question the row raises: who else got this, and which one do I open first. */
function openCampaign(domain){
  const c = S.campaigns.find(x => x.sender_domain === domain);
  if (!c) return;
  const hits = sorted(S.events.filter(e => e.sender_domain === domain));
  $('#drawerHd').innerHTML = `${sevG(c.worst_band)}<span class="m" style="font-size:12px">${esc(c.sender_domain)}</span>
    <span class="tag ${c.worst_band}">${c.worst_band} · ${c.worst_score}</span>
    <button class="x" aria-label="Close">×</button>`;
  $('#drawerIn').innerHTML = `
    <div style="font-size:15px;font-weight:600;margin-bottom:13px;line-height:1.35">${esc(c.headline)}</div>
    <dl class="kv">
      <dt>Sender</dt><dd class="m">${esc(c.sender_domain)}</dd>
      <dt>Mailboxes</dt><dd>${c.user_count} of ${S.org.users.length} in the organisation</dd>
      <dt>Total hits</dt><dd>${c.hits}</dd>
      <dt>Worst score</dt><dd class="m c-${c.worst_band}" style="font-weight:600">${c.worst_score} / 100</dd>
      <dt>Classified</dt><dd>${c.is_campaign
        ? '<span class="tag CRITICAL">campaign · multi-user</span>'
        : '<span class="tag">single target</span>'}</dd>
    </dl>
    <div class="sec">Signals shared across every hit</div>
    <span class="codes">${c.shared_signals.map(x => `<em>${esc(x)}</em>`).join('') || '—'}</span>
    <div class="sec">Who was reached<span class="r">click a row for that scan</span></div>
    <div class="panel">${table(hits)}</div>`;
  openDialog('#drawer');
}

async function openEvent(id){
  let payload;
  try { payload = await api('/dashboard/event/' + id); }
  catch (err) { return toast(err.message, 'bad'); }
  const { event: e, scan } = payload;
  $('#drawerHd').innerHTML = `${sevG(e.band)}<span class="m" style="font-size:12px">${esc(e.id)}</span>
    <span class="tag ${e.band}">${e.band} · ${e.score}</span>
    <button class="x" aria-label="Close">×</button>`;
  $('#drawerIn').innerHTML = `
    <div style="font-size:15px;font-weight:600;margin-bottom:13px;line-height:1.35">${esc(e.headline)}</div>
    <dl class="kv">
      <dt>User</dt><dd>${esc(e.user_name)}</dd>
      <dt>When</dt><dd class="m">${esc(e.at.replace('T',' ').slice(0,19))}</dd>
      <dt>Channel</dt><dd class="m">${esc(e.channel)}</dd>
      <dt>Sender domain</dt><dd class="m">${esc(e.sender_domain)}</dd>
      <dt>Response</dt><dd class="m" style="color:var(--ink2)">${e.actions.join(' · ') || '—'}</dd>
      <dt>Status</dt><dd><span class="tag ${e.status==='open'&&e.band==='CRITICAL'?'CRITICAL':''}">${esc(e.status)}</span></dd>
    </dl>
    <div class="sec">Signals that fired</div>
    ${scan ? scan.signals.map(s => `<div class="sig">
        <span class="w c-${s.severity==='critical'?'CRITICAL':s.severity==='high'?'HIGH':s.severity==='medium'?'MEDIUM':'LOW'}">+${s.weight}</span>
        <div><div class="nm">${esc(s.label)}</div><div class="dt">${esc(s.detail)}</div><div class="id">${esc(s.id)}</div></div></div>`).join('')
      : `<div class="panel"><div style="padding:13px 15px"><span class="codes">${e.reason_codes.map(c=>`<em>${esc(c)}</em>`).join('') || '—'}</span>
          <p style="font-size:12px;color:var(--ink3);margin-top:10px;line-height:1.5">Full signal detail is retained only for
          scans run in this session — historical events keep their reason codes, not their content. That is the privacy model
          working as intended.</p></div></div>`}`;
  openDialog('#drawer');
}

/* ── wiring ────────────────────────────────────────────────────────── */
document.addEventListener('click', async e => {
  if (e.target.closest('#keys .x') || e.target.id === 'keys') return closeDialog('#keys');
  if (e.target.closest('#drawer .x') || e.target.id === 'drawer') return closeDialog('#drawer');
  const g = e.target.closest('[data-go]');       if (g) return go(g.dataset.go);
  const f = e.target.closest('[data-f]');        if (f){ filter = f.dataset.f; return events(); }
  const s = e.target.closest('[data-srt]');      if (s){ const k=s.dataset.srt;
    sort = { k, d: sort.k===k ? -sort.d : -1 }; events(); overview(); return; }
  const st = e.target.closest('[data-st]');
  if (st){ const [id,status] = st.dataset.st.split('|');
    try {
      await api(`/dashboard/event/${id}/status?status=${status}`, {method:'POST'});
      toast(`${id} marked ${status}`, 'ok');
      return load();
    } catch (err) { return toast(err.message, 'bad'); }
  }
  const cp = e.target.closest('[data-camp]');    if (cp) return openCampaign(cp.dataset.camp);
  const ev = e.target.closest('[data-ev]');      if (ev) return openEvent(ev.dataset.ev);
  if (e.target.id === 'pick') $('#file').click();
  if (e.target.id === 'qClear'){ query = ''; events(); return $('#q')?.focus(); }
  if (e.target.id === 'btnRun'){ const t = $('#raw').value.trim();
    t ? runScan(t) : toast('Paste an email first', 'bad'); }
  const sm = e.target.closest('[data-sample]');
  if (sm){ const s = SAMPLES[+sm.dataset.sample];
    go('scan'); $('#raw').value = s.text; runScan(s.text); }
});

$('#btnScanNav').onclick = () => go('scan');
$('#btnKeys').onclick = () => openDialog('#keys');
$('#btnReset').onclick = async () => {
  if (!confirm('Clear every scan and event, and reload the seeded demo history?')) return;
  try {
    await api('/reset',{method:'POST'});
    lastScan = null; query = ''; filter = 'ALL';
    await load(); go('overview'); toast('Demo data reset', 'ok');
  } catch (err) { toast(err.message, 'bad'); }
};

/* Debounced so a long event list is not re-rendered on every keystroke. */
let qt;
document.addEventListener('input', e => {
  if (e.target.id !== 'q') return;
  clearTimeout(qt);
  const v = e.target.value, pos = e.target.selectionStart;
  qt = setTimeout(() => {
    query = v.trim(); events();
    const box = $('#q');
    if (box){ box.focus(); box.setSelectionRange(pos, pos); }
  }, 160);
});
document.addEventListener('change', e => { if (e.target.id === 'file' && e.target.files[0]) runEml(e.target.files[0]); });

/* Enter/Space activate the rows that are focusable but are not <button>s. */
document.addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const row = e.target.closest?.('[data-ev],[data-camp]');
  if (!row) return;
  e.preventDefault();
  row.dataset.camp ? openCampaign(row.dataset.camp) : openEvent(row.dataset.ev);
});

document.addEventListener('keydown', e => {
  trapTab(e);
  if (e.key === 'Escape'){ closeDialog('#keys') || closeDialog('#drawer'); return; }
  const typing = e.target.tagName === 'TEXTAREA' || e.target.tagName === 'INPUT';
  if (e.key === '/' && !typing){ e.preventDefault(); go('events'); return $('#q')?.focus(); }
  if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '?'){ e.preventDefault(); return openDialog('#keys'); }
  const n = parseInt(e.key, 10);
  if (n >= 1 && n <= VIEWS.length) return go(VIEWS[n-1][0]);
  const k = e.key.toLowerCase();
  if (k === 's') return go('scan');
  if (k === 'r'){ toast('Refreshing…'); load().catch(err => toast(err.message,'bad')); }
});
['dragover','dragenter'].forEach(t => document.addEventListener(t, e => {
  if ($('#drop')){ e.preventDefault(); $('#drop').classList.add('hot'); } }));
['dragleave','drop'].forEach(t => document.addEventListener(t, e => {
  if ($('#drop')){ e.preventDefault(); $('#drop').classList.remove('hot'); } }));
document.addEventListener('drop', e => {
  const f = e.dataTransfer?.files?.[0];
  if (!f) return;
  // The parser wants a message, not a spreadsheet. Say so before the round trip.
  if (!/\.(eml|txt|msg)$/i.test(f.name) && !/^(text|message)\//.test(f.type))
    return toast(`${f.name} is not an email file`, 'bad');
  runEml(f);
});

/* Deep link: /#campaigns opens straight to that view. Handy mid-demo. */
const wanted = location.hash.slice(1);
go(VIEWS.some(v => v[0] === wanted) ? wanted : 'overview');
skeleton();

function boot(){
  return load().catch(err => {
    $('#offline')?.remove();
    document.body.insertAdjacentHTML('beforeend',
      `<div id="offline" style="position:fixed;inset:0;z-index:99;display:grid;place-items:center;
         background:#080B10;color:#F2564B;font-family:'IBM Plex Mono',monospace;font-size:12.5px;
         text-align:center;padding:20px;line-height:1.7">
         <div>Backend unreachable — is uvicorn running?<br>
           <span style="color:#6C7A8B">${esc(err.message)}</span><br><br>
           <span style="color:#6C7A8B">cd code/backend &amp;&amp; ./run.sh</span><br><br>
           <button id="retry" style="border:1px solid #232F3C;color:#E4EBF3;padding:7px 16px;
             border-radius:4px;font-family:inherit;font-size:11px;letter-spacing:.08em">RETRY</button>
         </div></div>`);
    $('#retry').onclick = () => { $('#offline').remove(); boot(); };
  });
}
boot().then(() => $('#offline')?.remove());
