import { scoreExposure, normalizeDomain, parseIP, isDeniedTarget, isDocDomain, isDocIPv4, isPrivateIPv4 } from './score.js';
import { DEMO, DEMO_PASSWORD } from './demo.js';
import {
  checkPassword, lookupInternetDB, lookupMyIP, lookupDns, lookupCerts, lookupWayback,
  errorShape, describePrivateOrDoc,
} from './apis.js';
import { mountOnion } from './onion.js';

const RING = 2 * Math.PI * 52;
const state = {
  view: 'scope',
  mode: 'idle', // idle | demo | live
  consent: false,
  scanning: false,
  checkingPassword: false,
  report: null,
  password: null,
};

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

function showView(name) {
  state.view = name;
  $$('.view').forEach((v) => { v.hidden = v.id !== `view-${name}`; });
  $$('.nav-btn, .tab-btn').forEach((b) => {
    const on = b.dataset.view === name;
    b.setAttribute('aria-current', on ? 'page' : 'false');
    b.classList.toggle('is-on', on);
  });
  if (name === 'learn' && !$('#onionRoot').dataset.ready) {
    mountOnion($('#onionRoot'));
    $('#onionRoot').dataset.ready = '1';
  }
  const main = $('#main');
  if (main) main.focus({ preventScroll: true });
}

function setRing(score, tone) {
  const fg = $('#scoreRing');
  const label = $('#scoreNum');
  const title = $('#scoreTitle');
  const blurb = $('#scoreBlurb');
  if (!fg) return;
  const shown = Number.isFinite(score) ? score : 0;
  fg.style.strokeDashoffset = String(RING - (RING * shown) / 100);
  fg.dataset.tone = tone || 'idle';
  label.textContent = state.report ? String(shown) : '—';
  if (state.report) {
    title.textContent = state.report.label.title;
    blurb.textContent = state.report.label.blurb;
  } else {
    title.textContent = 'No scan yet';
    blurb.textContent = 'Run the built-in demo, or check an asset you own.';
  }
}

function severityRank(s) {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 }[s] ?? 9;
}

function renderFindings(report) {
  const box = $('#findings');
  const meta = $('#resultMeta');
  if (!report) {
    box.innerHTML = '';
    meta.hidden = true;
    return;
  }
  meta.hidden = false;
  const mode = state.mode === 'demo' ? 'Demo report' : 'Live report';
  const partial = report.complete ? 'Complete enough to score' : 'Partial — some sources were blocked or timed out';
  const target = report.targetLabel || '';
  meta.innerHTML = `<strong>${esc(mode)}</strong> · ${esc(partial)}${target ? ` · ${esc(target)}` : ''}`;

  const findings = [...report.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  const missing = report.missing || [];
  let html = findings.map((f) => `
    <article class="finding sev-${esc(f.severity)}">
      <header>
        <span class="pill">${esc(f.severity)}</span>
        <h3>${esc(f.title)}</h3>
      </header>
      <p>${esc(f.detail)}</p>
      <p class="fix"><strong>What to do:</strong> ${esc(f.fix)}</p>
      <p class="src">${esc(f.source || '')}${f.points ? ` · +${f.points} to exposure` : ''}</p>
      ${extraBlock(f)}
    </article>
  `).join('');

  if (missing.length) {
    html += missing.map((m) => `
      <article class="finding sev-info">
        <header><span class="pill">unavailable</span><h3>${esc(missingTitle(m.id))}</h3></header>
        <p>${esc(m.reason)}</p>
        ${m.url ? `<p class="fix"><a href="${esc(m.url)}" target="_blank" rel="noopener noreferrer">Open the public source</a></p>` : ''}
      </article>
    `).join('');
  }
  box.innerHTML = html || '<p class="muted">No findings.</p>';
}

function missingTitle(id) {
  return {
    internetdb: 'InternetDB lookup was unavailable',
    dns: 'DNS lookup was unavailable',
    certs: 'Certificate Transparency was unavailable',
    wayback: 'The Wayback Machine listing was unavailable',
  }[id] || 'A source was unavailable';
}

function extraBlock(f) {
  if (!f.extra || !f.extra.length) return '';
  const items = f.extra.slice(0, 40).map((item) => {
    if (typeof item === 'string') return `<li>${esc(item)}</li>`;
    const url = item.original || item.url || '';
    const ts = item.timestamp ? formatWayback(item.timestamp) : '';
    const href = url && item.timestamp
      ? `https://web.archive.org/web/${item.timestamp}/${url}`
      : (url.startsWith('http') ? url : '');
    const label = `${url}${ts ? ` (${ts})` : ''}`;
    return href
      ? `<li><a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a></li>`
      : `<li>${esc(label)}</li>`;
  }).join('');
  return `<details><summary>Show details (${Math.min(f.extra.length, 40)}${f.extra.length > 40 ? '+' : ''})</summary><ul class="extra">${items}</ul></details>`;
}

function formatWayback(ts) {
  const s = String(ts);
  if (s.length < 8) return s;
  return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function applyReport(report) {
  state.report = report;
  const tone = report ? report.label.id : 'idle';
  setRing(report ? report.score : 0, tone);
  renderFindings(report);
  $('#demoBanner').hidden = state.mode !== 'demo';
  updateMini(report);
}

function updateMini(report) {
  const el = $('#miniStats');
  if (!el) return;
  if (!report) {
    el.innerHTML = `
      <div><strong>—</strong><span>open ports</span></div>
      <div><strong>—</strong><span>hostnames in certs</span></div>
      <div><strong>—</strong><span>mail policy</span></div>`;
    return;
  }
  const ports = (report.internetdb && report.internetdb.ports) ? report.internetdb.ports.length : '—';
  const certs = (report.certs && report.certs.subdomains) ? report.certs.subdomains.length : '—';
  let mail = '—';
  if (report.dns && !report.dns.error) {
    if (report.dns.dmarc && report.dns.dmarc.policy === 'reject') mail = 'DMARC reject';
    else if (report.dns.dmarc && report.dns.dmarc.present) mail = `DMARC ${report.dns.dmarc.policy || 'set'}`;
    else mail = 'No DMARC';
  }
  el.innerHTML = `
    <div><strong>${esc(String(ports))}</strong><span>open ports</span></div>
    <div><strong>${esc(String(certs))}</strong><span>hostnames in certs</span></div>
    <div><strong>${esc(mail)}</strong><span>mail policy</span></div>`;
}

function setStatus(msg, tone = '') {
  const el = $('#scanStatus');
  el.textContent = msg || '';
  el.dataset.tone = tone;
}

async function runDemo() {
  if (state.scanning) return;
  state.mode = 'demo';
  state.scanning = true;
  setStatus('Loading the built-in demo…', '');
  const report = scoreExposure(DEMO);
  report.targetLabel = 'example.com on 192.0.2.10 (reserved demo data)';
  report.internetdb = DEMO.internetdb;
  report.dns = DEMO.dns;
  report.certs = DEMO.certs;
  report.wayback = DEMO.wayback;
  report.password = DEMO.password;
  applyReport(report);
  renderPassword({ checked: true, pwned: true, count: DEMO.password.count, demo: true });
  setStatus('Demo report ready. This used reserved documentation data, not a live host.', 'ok');
  state.scanning = false;
  $('#results').scrollIntoView({ behavior: prefersReduced() ? 'auto' : 'smooth', block: 'start' });
}

function prefersReduced() {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function requireConsent() {
  const box = $('#consentBox');
  state.consent = box.checked;
  if (!state.consent) {
    setStatus('Check the box confirming you own this asset, or have written permission, before a live lookup.', 'warn');
    box.focus();
    return false;
  }
  return true;
}

async function runLive() {
  if (state.scanning) return;
  const raw = $('#targetInput').value;
  const ip = parseIP(raw);
  const domain = ip ? null : normalizeDomain(raw);
  if (!ip && !domain) {
    setStatus('Enter a domain you own (example: mydomain.com) or a public IP address.', 'warn');
    $('#targetInput').focus();
    return;
  }
  if (domain && isDeniedTarget(domain)) {
    setStatus('That looks like someone else’s infrastructure. ShadowScope only checks assets you own or have written permission to test.', 'warn');
    return;
  }
  if (domain && isDocDomain(domain)) {
    setStatus('example.com is a reserved documentation domain. Loading the built-in demo instead.', 'ok');
    await runDemo();
    return;
  }
  if (ip && isDocIPv4(ip)) {
    setStatus(describePrivateOrDoc(ip), 'ok');
    await runDemo();
    return;
  }
  if (ip && isPrivateIPv4(ip)) {
    setStatus(describePrivateOrDoc(ip), 'warn');
    return;
  }
  if (!requireConsent()) return;

  state.mode = 'live';
  state.scanning = true;
  $('#scanBtn').disabled = true;
  setStatus('Looking up public records. Only free, no-key sources are used. Nothing is stored on a server of ours — there is no server.', '');

  const collected = { password: state.password && state.password.checked ? state.password : null };
  const missingExtras = [];
  let targetLabel = domain || ip;

  try {
    if (domain) {
      setStatus('Checking DNS, certificates, archives, and any public addresses…');
      const dns = await settle('dns', () => lookupDns(domain), collected, missingExtras, `https://dns.google/query?name=${encodeURIComponent(domain)}&type=TXT`);
      const certsP = settle('certs', () => lookupCerts(domain), collected, missingExtras, `https://crt.sh/?q=${encodeURIComponent(domain)}`);
      const waybackP = settle('wayback', () => lookupWayback(domain), collected, missingExtras, `https://web.archive.org/web/*/${domain}/*`);
      await Promise.all([certsP, waybackP]);
      const addresses = [];
      if (dns && !dns.error) {
        addresses.push(...(dns.ipv4 || []), ...(dns.ipv6 || []));
      }
      const publicIp = addresses.map(parseIP).find((x) => x && !isPrivateIPv4(x) && !isDocIPv4(x));
      if (publicIp) {
        targetLabel = `${domain} · ${publicIp}`;
        await settle('internetdb', () => lookupInternetDB(publicIp), collected, missingExtras, `https://internetdb.shodan.io/${publicIp}`);
      } else {
        collected.internetdb = { error: 'No public IP was found in DNS, so InternetDB was not queried.', code: 'no-ip' };
        missingExtras.push({ id: 'internetdb', reason: collected.internetdb.error });
      }
    } else {
      setStatus(`Looking up public InternetDB records for ${ip}…`);
      const idb = await settle('internetdb', () => lookupInternetDB(ip), collected, missingExtras, `https://internetdb.shodan.io/${ip}`);
      const host = idb && !idb.error && (idb.hostnames || []).map(normalizeDomain).find(Boolean);
      if (host && !isDeniedTarget(host)) {
        targetLabel = `${ip} · ${host}`;
        await Promise.all([
          settle('dns', () => lookupDns(host), collected, missingExtras, `https://dns.google/query?name=${encodeURIComponent(host)}&type=TXT`),
          settle('certs', () => lookupCerts(host), collected, missingExtras, `https://crt.sh/?q=${encodeURIComponent(host)}`),
          settle('wayback', () => lookupWayback(host), collected, missingExtras, `https://web.archive.org/web/*/${host}/*`),
        ]);
      }
    }

    const report = scoreExposure(collected);
    report.targetLabel = targetLabel;
    report.internetdb = collected.internetdb;
    report.dns = collected.dns;
    report.certs = collected.certs;
    report.wayback = collected.wayback;
    report.password = collected.password;
    applyReport(report);
    const nFail = (report.missing || []).length;
    setStatus(nFail ? `Report ready, with ${nFail} source${nFail === 1 ? '' : 's'} unavailable.` : 'Report ready.', nFail ? 'warn' : 'ok');
    $('#results').scrollIntoView({ behavior: prefersReduced() ? 'auto' : 'smooth', block: 'start' });
  } catch (err) {
    setStatus(err && err.message ? err.message : 'The lookup failed.', 'warn');
  } finally {
    state.scanning = false;
    $('#scanBtn').disabled = false;
  }
}

async function settle(key, fn, collected, missing, url) {
  try {
    const data = await fn();
    collected[key] = data;
    return data;
  } catch (err) {
    const shaped = errorShape(err, url);
    collected[key] = shaped;
    missing.push({ id: key, reason: shaped.error, url: shaped.url });
    return shaped;
  }
}

async function useMyIp() {
  if (state.scanning) return;
  setStatus('Asking a public IP service what address this browser is coming from…');
  try {
    const ip = await lookupMyIP();
    $('#targetInput').value = ip;
    setStatus(`Your current public address appears to be ${ip}. Confirm you want to look up public records for this address, then check the consent box and scan.`, 'ok');
  } catch (err) {
    setStatus(err && err.message ? err.message : 'Could not detect this browser’s public IP.', 'warn');
  }
}

function renderPassword(result) {
  const el = $('#pwResult');
  if (!result) { el.innerHTML = ''; return; }
  if (result.error) {
    el.innerHTML = `<p class="status warn">${esc(result.error)}</p>`;
    return;
  }
  if (result.pwned) {
    el.innerHTML = `<p class="status bad">${result.demo ? 'Demo: the well-known password “password” ' : 'This password '}has been seen <strong>${Number(result.count).toLocaleString()}</strong> times in known breaches. Stop using it. Only a 5-character hash prefix left this browser.</p>`;
  } else {
    el.innerHTML = `<p class="status ok">This password did not appear in the published breach list. That does not prove it is strong. Only a 5-character hash prefix left this browser.</p>`;
  }
}

async function runPassword(demo = false) {
  if (state.checkingPassword) return;
  const input = $('#pwInput');
  const value = demo ? DEMO_PASSWORD : input.value;
  if (!demo && !value) {
    renderPassword({ error: 'Type a password first, or run the demo check.' });
    input.focus();
    return;
  }
  state.checkingPassword = true;
  $('#pwBtn').disabled = true;
  try {
    const result = await checkPassword(value);
    result.demo = demo;
    state.password = result;
    renderPassword(result);
    if (state.report) {
      const next = scoreExposure({
        ...collectFromReport(state.report),
        password: result,
      });
      next.targetLabel = state.report.targetLabel;
      next.internetdb = state.report.internetdb;
      next.dns = state.report.dns;
      next.certs = state.report.certs;
      next.wayback = state.report.wayback;
      next.password = result;
      applyReport(next);
    }
  } catch (err) {
    renderPassword({ error: err && err.message ? err.message : 'The password list could not be reached.' });
  } finally {
    state.checkingPassword = false;
    $('#pwBtn').disabled = false;
    if (!demo) input.value = '';
  }
}

function collectFromReport(report) {
  return {
    internetdb: report.internetdb,
    dns: report.dns,
    certs: report.certs,
    wayback: report.wayback,
  };
}

function onNavClick(ev) {
  const btn = ev.target.closest('[data-view]');
  if (!btn) return;
  ev.preventDefault();
  showView(btn.dataset.view);
}

function init() {
  $('#year').textContent = String(new Date().getFullYear());
  document.addEventListener('click', onNavClick);
  $('#demoBtn').addEventListener('click', runDemo);
  $('#scanBtn').addEventListener('click', runLive);
  $('#myIpBtn').addEventListener('click', useMyIp);
  $('#pwBtn').addEventListener('click', () => runPassword(false));
  $('#pwDemoBtn').addEventListener('click', () => runPassword(true));
  $('#consentBox').addEventListener('change', (e) => { state.consent = e.target.checked; });
  $('#targetInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runLive(); });
  $('#pwInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runPassword(false); });
  setRing(0, 'idle');
  updateMini(null);
  showView('scope');
}

init();
