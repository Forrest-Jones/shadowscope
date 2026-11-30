/** Browser fetches against free, no-key public APIs. Failures become structured errors, never thrown to the console as surprises. */
import {
  parseSpf, parseDmarc, collectTxt, normalizeDomain, parseIP, isDocIPv4, isPrivateIPv4,
} from './score.js';
import { sha1Hex, splitHash, findPwnedCount } from './crypto.js';

const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'smtp'];

export class ApiError extends Error {
  constructor(message, { code = 'error', status = 0, url = '' } = {}) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.url = url;
  }
}

export async function fetchWithTimeout(url, { timeout = 10000, headers = {}, as = 'json' } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers });
    if (!res.ok) {
      const code = res.status === 404 ? 'not-found' : 'http';
      throw new ApiError(`Request failed (${res.status})`, { code, status: res.status, url });
    }
    if (as === 'text') return await res.text();
    return await res.json();
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err && err.name === 'AbortError') {
      throw new ApiError('The request timed out. You can try again, or open the public source in a new tab.', { code: 'timeout', url });
    }
    // TypeError from fetch is the usual CORS / network failure in a browser.
    throw new ApiError('This browser could not read that source. It may be blocked by CORS, an extension, or a network error. The public page is still available in a new tab.', { code: 'cors', url });
  } finally {
    clearTimeout(t);
  }
}

export function errorShape(err, fallbackUrl) {
  return {
    error: err && err.message ? err.message : String(err || 'Unknown error'),
    code: err && err.code ? err.code : 'error',
    url: (err && err.url) || fallbackUrl || '',
  };
}

export async function checkPassword(password) {
  const sha1 = await sha1Hex(password);
  const { prefix, suffix } = splitHash(sha1);
  const url = `https://api.pwnedpasswords.com/range/${prefix}`;
  const text = await fetchWithTimeout(url, {
    timeout: 10000,
    as: 'text',
    headers: { 'Add-Padding': 'true', 'User-Agent': 'ShadowScope (defensive personal check)' },
  });
  const count = findPwnedCount(text, suffix);
  return { checked: true, pwned: count > 0, count, prefix };
}

export async function lookupInternetDB(ip) {
  const url = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  try {
    const data = await fetchWithTimeout(url, { timeout: 10000, headers: { Accept: 'application/json' } });
    return {
      ip: data.ip || ip,
      hostnames: data.hostnames || [],
      ports: data.ports || [],
      cpes: data.cpes || [],
      tags: data.tags || [],
      vulns: data.vulns || [],
    };
  } catch (err) {
    if (err && err.status === 404) {
      return { ip, hostnames: [], ports: [], cpes: [], tags: [], vulns: [] };
    }
    throw err;
  }
}

export async function lookupMyIP() {
  const url = 'https://api.ipify.org?format=json';
  try {
    const data = await fetchWithTimeout(url, { timeout: 8000, headers: { Accept: 'application/json' } });
    const ip = parseIP(data && data.ip);
    if (!ip) throw new ApiError('The IP service returned an unexpected value.', { code: 'parse', url });
    return ip;
  } catch (err) {
    const text = await fetchWithTimeout('https://ipv4.icanhazip.com/', { timeout: 8000, as: 'text' });
    const ip = parseIP(text.trim());
    if (!ip) throw err;
    return ip;
  }
}

export async function dohQuery(name, type, endpoint = 'cloudflare') {
  const url = endpoint === 'google'
    ? `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
    : `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  try {
    return await fetchWithTimeout(url, { timeout: 8000, headers: { Accept: 'application/dns-json' } });
  } catch (err) {
    if (endpoint === 'cloudflare') return dohQuery(name, type, 'google');
    throw err;
  }
}

function answersOf(body) {
  return (body && Array.isArray(body.Answer)) ? body.Answer : [];
}

export async function lookupDns(domain) {
  const [txt, dmarc, mx, a, aaaa] = await Promise.all([
    dohQuery(domain, 'TXT'),
    dohQuery(`_dmarc.${domain}`, 'TXT'),
    dohQuery(domain, 'MX'),
    dohQuery(domain, 'A'),
    dohQuery(domain, 'AAAA'),
  ]);
  const spf = parseSpf(collectTxt(answersOf(txt)));
  const dmarcRec = parseDmarc(collectTxt(answersOf(dmarc)));
  const mxAnswers = answersOf(mx).filter((a) => a.type === 15 || a.type === 'MX');
  const ipv4 = answersOf(a).filter((x) => x.type === 1 || x.type === 'A').map((x) => x.data).filter(Boolean);
  const ipv6 = answersOf(aaaa).filter((x) => x.type === 28 || x.type === 'AAAA').map((x) => x.data).filter(Boolean);

  const selectorsTried = DKIM_SELECTORS.slice();
  const found = [];
  const dkimResults = await Promise.allSettled(
    selectorsTried.map((sel) => dohQuery(`${sel}._domainkey.${domain}`, 'TXT')),
  );
  dkimResults.forEach((result, i) => {
    if (result.status !== 'fulfilled') return;
    const recs = collectTxt(answersOf(result.value));
    if (recs.some((r) => /v=DKIM1/i.test(r) || /p=/.test(r))) found.push(selectorsTried[i]);
  });

  return {
    mx: mxAnswers.length > 0,
    spf,
    dmarc: dmarcRec,
    dkim: { checked: true, found: found.length > 0, selectors: found, selectorsTried },
    ipv4,
    ipv6,
  };
}

export async function lookupCerts(domain) {
  const url = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json&exclude=expired`;
  const data = await fetchWithTimeout(url, {
    timeout: 15000,
    headers: { Accept: 'application/json' },
  });
  if (!Array.isArray(data)) {
    throw new ApiError('Certificate Transparency returned an unexpected response.', { code: 'parse', url });
  }
  const names = new Set();
  for (const row of data) {
    const blob = `${row.common_name || ''}\n${row.name_value || ''}`;
    for (const part of blob.split(/[\n,\s]+/)) {
      const n = normalizeDomain(part.replace(/^\*\./, ''));
      if (!n) continue;
      if (n === domain || n.endsWith(`.${domain}`)) names.add(n);
    }
  }
  return { subdomains: [...names].sort(), sourceUrl: `https://crt.sh/?q=${encodeURIComponent(domain)}` };
}

function flattenCdx(json) {
  if (!Array.isArray(json) || json.length === 0) return [];
  const header = json[0];
  const rows = typeof header[0] === 'string' && header.includes('original') ? json.slice(1) : json;
  const idx = {
    original: Array.isArray(header) ? header.indexOf('original') : 0,
    timestamp: Array.isArray(header) ? header.indexOf('timestamp') : 1,
    status: Array.isArray(header) ? Math.max(header.indexOf('statuscode'), header.indexOf('status')) : 2,
  };
  const out = [];
  for (const row of rows) {
    if (Array.isArray(row)) {
      out.push({
        original: row[idx.original >= 0 ? idx.original : 0],
        timestamp: row[idx.timestamp >= 0 ? idx.timestamp : 1],
        status: String(row[idx.status >= 0 ? idx.status : 2] || ''),
      });
    } else if (row && row.original) {
      out.push({ original: row.original, timestamp: row.timestamp, status: String(row.statuscode || row.status || '') });
    }
  }
  return out.filter((u) => u.original);
}

export async function lookupWayback(domain) {
  const cdx = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}/*&output=json&fl=original,timestamp,statuscode&collapse=urlkey&filter=statuscode:200&limit=40`;
  try {
    const json = await fetchWithTimeout(cdx, { timeout: 12000 });
    const urls = flattenCdx(json);
    return { urls, calendarUrl: `https://web.archive.org/web/*/${domain}/*`, source: 'cdx' };
  } catch (err) {
    const available = `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`;
    try {
      const data = await fetchWithTimeout(available, { timeout: 8000 });
      const closest = data && data.archived_snapshots && data.archived_snapshots.closest;
      const urls = closest && closest.url ? [{ original: closest.url, timestamp: closest.timestamp, status: String(closest.status || '') }] : [];
      return {
        urls,
        calendarUrl: `https://web.archive.org/web/*/${domain}/*`,
        source: 'available',
        note: 'A full archive listing was not available in this browser, so only the nearest snapshot is shown. Open the Wayback Machine calendar for the rest.',
      };
    } catch {
      throw err;
    }
  }
}

export function describePrivateOrDoc(ip) {
  if (isDocIPv4(ip)) {
    return 'That address is in a reserved documentation range (TEST-NET). It is used for examples, not as a real public host. Run the built-in demo to see a sample report.';
  }
  if (isPrivateIPv4(ip)) {
    return 'That is a private or local address. Shodan’s InternetDB only covers hosts on the public internet, so a live lookup would not have data for it.';
  }
  return null;
}

export { DKIM_SELECTORS };
