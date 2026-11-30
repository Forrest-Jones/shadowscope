/** Pure scoring and parsing helpers. Safe to import from Node tests and the browser. */

export const RISK_PORTS = {
  21: { name: 'FTP', severity: 'high', points: 16, fix: 'FTP sends passwords in the clear. Turn it off on the public internet. Use SFTP or a signed-in file share instead.' },
  23: { name: 'Telnet', severity: 'critical', points: 24, fix: 'Telnet sends everything, including passwords, in the clear. Disable Telnet and use SSH with keys, or do not expose remote admin at all.' },
  22: { name: 'SSH', severity: 'medium', points: 8, fix: 'If you need SSH, turn off password login, use keys only, keep it updated, and restrict it to your own IP. If you do not need it, close the port.' },
  25: { name: 'SMTP', severity: 'medium', points: 8, fix: 'An open mail port on the public internet is a favorite abuse target. If this host is not a mail server, close port 25. If it is, require authentication and keep the software updated.' },
  53: { name: 'DNS', severity: 'medium', points: 8, fix: 'Public DNS resolvers are often misused for amplification attacks. If this is not a DNS server you mean to run, close port 53. If it is, allow only the queries you intend and disable recursion for the world.' },
  80: { name: 'HTTP', severity: 'low', points: 3, fix: 'Keep port 80 only as a redirect to HTTPS. Do not serve logins or forms over plain HTTP.' },
  110: { name: 'POP3', severity: 'high', points: 14, fix: 'Plain POP3 can expose mailbox passwords. Close it, or require POP3S, and prefer a modern mail client over opening this to the world.' },
  135: { name: 'RPC', severity: 'critical', points: 22, fix: 'Windows RPC should not be on the public internet. Close port 135 at the firewall.' },
  139: { name: 'NetBIOS', severity: 'critical', points: 22, fix: 'NetBIOS file sharing does not belong on the public internet. Close port 139.' },
  143: { name: 'IMAP', severity: 'high', points: 12, fix: 'Plain IMAP can expose mailbox passwords. Close it or require IMAPS, and do not leave it open to the whole internet if you can help it.' },
  389: { name: 'LDAP', severity: 'high', points: 16, fix: 'Directory services should not be public. Close LDAP or put it behind a VPN.' },
  443: { name: 'HTTPS', severity: 'info', points: 0, fix: 'HTTPS is expected. Keep certificates current and turn off outdated TLS versions.' },
  445: { name: 'SMB', severity: 'critical', points: 24, fix: 'Windows file sharing (SMB) on the public internet is how ransomware often starts. Close port 445 at the firewall. Use a VPN if you need remote files.' },
  1433: { name: 'Microsoft SQL', severity: 'critical', points: 22, fix: 'A database should not be reachable from the whole internet. Close port 1433 and allow only your app server, preferably over a private network or VPN.' },
  1521: { name: 'Oracle', severity: 'critical', points: 22, fix: 'Close the Oracle listener to the public internet. Allow only the application that needs it, on a private network.' },
  3306: { name: 'MySQL / MariaDB', severity: 'critical', points: 22, fix: 'A database should not be on the public internet. Close port 3306 and let only your own app server connect, on a private network or VPN.' },
  3389: { name: 'Remote Desktop', severity: 'critical', points: 24, fix: 'RDP on the public internet is scanned constantly. Close port 3389. If you need remote desktop, put it behind a VPN or a broker that requires strong sign-in.' },
  5432: { name: 'PostgreSQL', severity: 'critical', points: 22, fix: 'Close PostgreSQL to the public internet. Allow only your application, on a private network or VPN.' },
  5900: { name: 'VNC', severity: 'critical', points: 22, fix: 'VNC often has weak or no encryption. Do not expose it. Use a VPN or a better remote-desktop tool with strong sign-in.' },
  6379: { name: 'Redis', severity: 'critical', points: 22, fix: 'Redis on the public internet is frequently left with no password. Close port 6379 and bind it to localhost or a private network.' },
  8080: { name: 'HTTP-alt', severity: 'medium', points: 8, fix: 'Port 8080 is often a staging or admin interface that was never meant to be public. Close it, or put it behind sign-in and HTTPS.' },
  8443: { name: 'HTTPS-alt', severity: 'medium', points: 6, fix: 'Alternate HTTPS ports often hide admin panels. Confirm what is running, require strong sign-in, and close it if you do not need it public.' },
  8888: { name: 'HTTP-dev', severity: 'medium', points: 8, fix: 'Port 8888 is a common developer or notebook port. It should not be public. Close it or put it behind a VPN.' },
  9200: { name: 'Elasticsearch', severity: 'critical', points: 22, fix: 'Elasticsearch is often left open with no sign-in and has leaked a lot of data that way. Close port 9200 to the internet and require authentication on a private network.' },
  11211: { name: 'Memcached', severity: 'critical', points: 22, fix: 'Memcached should never be public. Close port 11211. Open servers are used in attacks and can expose cached data.' },
  27017: { name: 'MongoDB', severity: 'critical', points: 22, fix: 'MongoDB on the public internet has a long history of being left open. Close port 27017 and allow only your app, with authentication, on a private network.' },
  2375: { name: 'Docker', severity: 'critical', points: 24, fix: 'An open Docker port lets a stranger run software on your machine. Close port 2375 immediately. If you need Docker remotely, use a protected socket, never the open TCP API.' },
  10250: { name: 'Kubelet', severity: 'critical', points: 24, fix: 'A public kubelet port can expose a Kubernetes node. Bind it to the private cluster network and require authentication.' },
  5000: { name: 'Dev HTTP', severity: 'medium', points: 6, fix: 'Port 5000 is often a development server. Close it on the public internet.' },
  8000: { name: 'Dev HTTP', severity: 'medium', points: 6, fix: 'Port 8000 is often a development server. Close it on the public internet.' },
  9090: { name: 'Admin HTTP', severity: 'medium', points: 8, fix: 'Port 9090 often belongs to Prometheus or another admin tool. It should not be public without sign-in.' },
};

export const DANGER_TAGS = new Set(['compromised', 'malware', 'c2', 'botnet', 'honeypot', 'vuln', 'vulnerable']);
export const WARN_TAGS = new Set(['self-signed', 'expired', 'starttls', 'database', 'scanner', 'iot', 'webcam', 'camera']);

export const SENSITIVE_PATH = /(^|\/)(\.git|\.env|\.svn|\.htaccess|wp-login|wp-config|wp-admin|phpmyadmin|adminer|admin|backup|dump|xmlrpc|server-status|config\.bak|web\.config|\.sql|id_rsa|\.pem|\.bak)(\/|\.|$)/i;
export const SENSITIVE_HOST = /^(admin|staging|stage|dev|test|vpn|phpmyadmin|jenkins|grafana|kibana|git|gitlab|backup|db|database|mailadmin|cpanel|webmail|intranet|internal)\./i;

export const DENIED_DOMAINS = new Set([
  'google.com', 'gmail.com', 'youtube.com', 'android.com', 'blogger.com',
  'facebook.com', 'fb.com', 'instagram.com', 'whatsapp.com', 'messenger.com',
  'microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com',
  'apple.com', 'icloud.com', 'amazon.com', 'aws.amazon.com', 'netflix.com',
  'twitter.com', 'x.com', 'github.com', 'githubusercontent.com',
  'reddit.com', 'linkedin.com', 'wikipedia.org', 'wikimedia.org',
  'cloudflare.com', 'cloudflare.net', 'paypal.com', 'ebay.com',
  'bankofamerica.com', 'chase.com', 'wellsfargo.com', 'citibank.com',
  'usaa.com', 'capitalone.com', 'americanexpress.com',
  'irs.gov', 'usa.gov', 'whitehouse.gov', 'nsa.gov', 'cia.gov', 'fbi.gov',
  'shodan.io', 'censys.io', 'haveibeenpwned.com', 'archive.org',
]);

export const DOC_DOMAINS = new Set(['example.com', 'example.net', 'example.org', 'example.edu', 'invalid', 'localhost', 'test']);

export function clamp(n, min, max) {
  return Math.min(max, Math.max(min, n));
}

export function exposureLabel(score) {
  if (score < 20) {
    return { id: 'low', title: 'Low exposure', blurb: 'A stranger looking at public records would not find much that is easy to abuse. Keep routine hygiene going.' };
  }
  if (score < 40) {
    return { id: 'moderate', title: 'Moderate exposure', blurb: 'There are a few things a stranger could use as a starting point. The fixes below are worth doing soon.' };
  }
  if (score < 70) {
    return { id: 'high', title: 'High exposure', blurb: 'Public records show services or gaps that attackers routinely look for. Treat the critical and high items as this week\'s work.' };
  }
  return { id: 'critical', title: 'Critical exposure', blurb: 'This asset is showing serious, publicly visible weaknesses. Close the dangerous ports and rotate any exposed passwords first.' };
}

export function passwordPoints(count) {
  if (!count || count <= 0) return 0;
  if (count <= 10) return 20;
  if (count <= 1000) return 30;
  if (count <= 100000) return 40;
  return 50;
}

export function passwordFindings(password) {
  if (!password || !password.checked) return [];
  if (!password.pwned) {
    return [{
      id: 'password-clean',
      title: 'This password did not appear in the known breach list',
      severity: 'ok',
      points: 0,
      detail: 'Have I Been Pwned has not seen this exact password in the breach data it publishes. That is not a guarantee it is strong, only that it is not on that list.',
      fix: 'Still use a unique password in a password manager, and turn on two-factor authentication.',
      source: 'Have I Been Pwned (k-anonymity)',
    }];
  }
  const count = Number(password.count) || 1;
  return [{
    id: 'password-pwned',
    title: `This password has been seen ${count.toLocaleString()} time${count === 1 ? '' : 's'} in known breaches`,
    severity: count > 1000 ? 'critical' : 'high',
    points: passwordPoints(count),
    detail: 'Attackers try common leaked passwords first. If you used this password on any real account, treat that account as at risk.',
    fix: 'Stop using this password everywhere. Change it on every account that shared it, use a password manager to make a unique one, and turn on two-factor authentication.',
    source: 'Have I Been Pwned (k-anonymity)',
  }];
}

export function portFindings(ports) {
  if (!Array.isArray(ports)) return [];
  const findings = [];
  const seen = new Set();
  for (const raw of ports) {
    const port = Number(raw);
    if (!Number.isFinite(port) || seen.has(port)) continue;
    seen.add(port);
    const meta = RISK_PORTS[port];
    if (meta) {
      if (meta.points === 0 && meta.severity === 'info') {
        findings.push({
          id: `port-${port}`,
          title: `Port ${port} (${meta.name}) is open`,
          severity: 'info',
          points: 0,
          detail: 'This is a normal public web port.',
          fix: meta.fix,
          source: 'Shodan InternetDB',
        });
      } else {
        findings.push({
          id: `port-${port}`,
          title: `Port ${port} (${meta.name}) is open on the public internet`,
          severity: meta.severity,
          points: meta.points,
          detail: `Internet-wide scanners have recorded this port as open. ${meta.name} on a public address is something attackers look for.`,
          fix: meta.fix,
          source: 'Shodan InternetDB',
        });
      }
    } else {
      findings.push({
        id: `port-${port}`,
        title: `Port ${port} is open`,
        severity: 'info',
        points: 2,
        detail: 'This port is visible from the internet. Confirm you meant to expose it and that the software behind it is updated and signed in.',
        fix: 'If you do not need this service to be public, close the port at your firewall or cloud security group.',
        source: 'Shodan InternetDB',
      });
    }
  }
  return findings;
}

export function vulnFindings(vulns) {
  if (!Array.isArray(vulns) || vulns.length === 0) return [];
  const unique = [...new Set(vulns.map(String))];
  const points = clamp(unique.length * 8, 0, 30);
  return [{
    id: 'cves',
    title: unique.length === 1
      ? `A known vulnerability is listed: ${unique[0]}`
      : `${unique.length} known vulnerabilities are listed for this host`,
    severity: unique.length >= 3 ? 'critical' : 'high',
    points,
    detail: `Shodan\'s InternetDB associated this address with: ${unique.slice(0, 12).join(', ')}${unique.length > 12 ? '…' : ''}. These IDs come from service banners and may be outdated or wrong, so verify before you panic — and before you ignore them.`,
    fix: 'Update or replace the listed software, then confirm the service is no longer running an affected version. If you do not need the service, turn it off.',
    source: 'Shodan InternetDB',
    extra: unique,
  }];
}

export function tagFindings(tags) {
  if (!Array.isArray(tags) || tags.length === 0) return [];
  const findings = [];
  const lower = tags.map((t) => String(t).toLowerCase());
  const danger = lower.filter((t) => DANGER_TAGS.has(t));
  const warn = lower.filter((t) => WARN_TAGS.has(t));
  if (danger.length) {
    findings.push({
      id: 'tags-danger',
      title: `Scanner tags include: ${danger.join(', ')}`,
      severity: 'critical',
      points: 20,
      detail: 'Internet scanners sometimes tag a host as compromised, malware-related, or otherwise dangerous. Treat this as a lead, then investigate on a machine you trust.',
      fix: 'Disconnect the host from the internet if you can, take a backup, run a malware check, rotate passwords and keys, and look at login logs. If you are unsure, get help from a professional.',
      source: 'Shodan InternetDB',
    });
  }
  if (warn.length) {
    findings.push({
      id: 'tags-warn',
      title: `Scanner tags include: ${warn.join(', ')}`,
      severity: 'medium',
      points: warn.includes('self-signed') || warn.includes('expired') ? 6 : 8,
      detail: 'These tags are not proof of a break-in, but they often mark weak or unusual setups that are worth a look.',
      fix: warn.some((t) => t === 'self-signed' || t === 'expired')
        ? 'Replace self-signed or expired certificates with a publicly trusted certificate (for example from Let\'s Encrypt).'
        : 'Confirm each tagged service is something you meant to run, is updated, and is not open wider than it needs to be.',
      source: 'Shodan InternetDB',
    });
  }
  return findings;
}

export function parseSpf(txtRecords) {
  const records = (txtRecords || [])
    .map((r) => (Array.isArray(r) ? r.join('') : String(r)))
    .map((s) => s.replace(/^"|"$/g, '').replace(/" "/g, ''))
    .filter((s) => /^v=spf1\b/i.test(s.trim()));
  if (!records.length) return { present: false, qualifier: null, all: null, raw: null };
  const raw = records[0];
  let all = null;
  const m = raw.match(/([~?+\-])all\b/i);
  if (m) all = m[1];
  else if (/\ball\b/i.test(raw)) all = '+';
  return { present: true, qualifier: all, all, raw };
}

export function parseDmarc(txtRecords) {
  const records = (txtRecords || [])
    .map((r) => (Array.isArray(r) ? r.join('') : String(r)))
    .map((s) => s.replace(/^"|"$/g, '').replace(/" "/g, ''))
    .filter((s) => /v\s*=\s*DMARC1/i.test(s));
  if (!records.length) return { present: false, policy: null, raw: null };
  const raw = records[0];
  const m = raw.match(/;\s*p\s*=\s*(none|quarantine|reject)\b/i) || raw.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
  return { present: true, policy: m ? m[1].toLowerCase() : 'unknown', raw };
}

export function dnsFindings(dns) {
  if (!dns) return [];
  const findings = [];
  if (dns.mx === false && !dns.spf?.present && !dns.dmarc?.present) {
    findings.push({
      id: 'dns-nomail',
      title: 'No mail server is published for this domain',
      severity: 'info',
      points: 0,
      detail: 'There is no MX record, so email authentication matters less. You can still add a tight SPF and a reject DMARC if you want to make spoofed mail harder.',
      fix: 'If you will never send mail from this domain, a DMARC record with p=reject and an SPF of v=spf1 -all is a simple hardening step.',
      source: 'DNS over HTTPS',
    });
    return findings;
  }

  const spf = dns.spf || { present: false };
  if (!spf.present) {
    findings.push({
      id: 'dns-spf-missing',
      title: 'No SPF record was found',
      severity: 'high',
      points: 12,
      detail: 'SPF tells the internet which servers may send mail for this domain. Without it, it is easier for someone to send mail that looks like it came from you.',
      fix: 'Add a TXT record on the domain itself starting with v=spf1, listing only the services that send your mail, and ending in ~all or (once you are sure) -all.',
      source: 'DNS over HTTPS',
    });
  } else if (spf.all === '+' || spf.qualifier === '+') {
    findings.push({
      id: 'dns-spf-passall',
      title: 'SPF ends in +all, which allows anyone to send',
      severity: 'high',
      points: 10,
      detail: `The record is: ${spf.raw || '+all'}. +all tells receiving servers to accept mail from any host.`,
      fix: 'Change +all to ~all while you test, then to -all once every real mail service is listed.',
      source: 'DNS over HTTPS',
    });
  } else if (spf.all === '?' || spf.qualifier === '?') {
    findings.push({
      id: 'dns-spf-neutral',
      title: 'SPF ends in ?all, which is almost the same as having no policy',
      severity: 'medium',
      points: 8,
      detail: `The record is: ${spf.raw || '?all'}.`,
      fix: 'Change ?all to ~all, then to -all once you are sure the record lists every real sender.',
      source: 'DNS over HTTPS',
    });
  } else if (spf.all === '~' || spf.qualifier === '~') {
    findings.push({
      id: 'dns-spf-soft',
      title: 'SPF uses a soft fail (~all)',
      severity: 'low',
      points: 3,
      detail: `The record is: ${spf.raw || '~all'}. Soft fail is a reasonable step while you test, but spoofed mail may still get through.`,
      fix: 'When every real mail service is listed, change ~all to -all.',
      source: 'DNS over HTTPS',
    });
  }

  const dmarc = dns.dmarc || { present: false };
  if (!dmarc.present) {
    findings.push({
      id: 'dns-dmarc-missing',
      title: 'No DMARC record was found',
      severity: 'high',
      points: 12,
      detail: 'DMARC tells receiving servers what to do with mail that fails SPF and DKIM, and can send you reports. Without it, spoofed mail is easier.',
      fix: 'Add a TXT record on _dmarc.yourdomain with v=DMARC1; p=none; rua=mailto:you@yourdomain so you can watch reports. Then move p= to quarantine, and later reject.',
      source: 'DNS over HTTPS',
    });
  } else if (dmarc.policy === 'none') {
    findings.push({
      id: 'dns-dmarc-none',
      title: 'DMARC is in monitor mode (p=none)',
      severity: 'medium',
      points: 6,
      detail: `The record is: ${dmarc.raw || 'p=none'}. This is a good start, but receiving servers will not yet quarantine or reject spoofed mail.`,
      fix: 'Read the reports, then raise the policy to p=quarantine and later p=reject.',
      source: 'DNS over HTTPS',
    });
  } else if (dmarc.policy === 'quarantine') {
    findings.push({
      id: 'dns-dmarc-quarantine',
      title: 'DMARC quarantines failing mail',
      severity: 'low',
      points: 2,
      detail: `The record is: ${dmarc.raw || 'p=quarantine'}.`,
      fix: 'When you are confident legitimate mail is signed and aligned, move to p=reject.',
      source: 'DNS over HTTPS',
    });
  } else if (dmarc.policy === 'reject') {
    findings.push({
      id: 'dns-dmarc-reject',
      title: 'DMARC is set to reject failing mail',
      severity: 'ok',
      points: 0,
      detail: 'This is the strong end state for DMARC.',
      fix: 'Keep an eye on reports so a new mail provider does not get blocked by accident.',
      source: 'DNS over HTTPS',
    });
  }

  if (dns.mx !== false && dns.dkim && dns.dkim.checked && !dns.dkim.found) {
    findings.push({
      id: 'dns-dkim-missing',
      title: 'No common DKIM selector was found',
      severity: 'medium',
      points: 8,
      detail: `Checked selectors: ${(dns.dkim.selectorsTried || []).join(', ') || 'common defaults'}. DKIM is a signature that helps prove mail really came from you. We cannot see every possible selector name, so this is a hint, not proof you have none.`,
      fix: 'In your mail provider (Google Workspace, Microsoft 365, Fastmail, and others), turn on DKIM and publish the TXT record they give you.',
      source: 'DNS over HTTPS',
    });
  } else if (dns.dkim && dns.dkim.found) {
    findings.push({
      id: 'dns-dkim-found',
      title: `DKIM was found on selector${dns.dkim.selectors.length === 1 ? '' : 's'} ${(dns.dkim.selectors || []).join(', ')}`,
      severity: 'ok',
      points: 0,
      detail: 'At least one common DKIM key is published.',
      fix: 'Make sure DMARC is aligned with this signature, and rotate keys if your provider asks you to.',
      source: 'DNS over HTTPS',
    });
  }
  return findings;
}

export function certFindings(certs) {
  if (!certs || !Array.isArray(certs.subdomains)) return [];
  const names = [...new Set(certs.subdomains.map((s) => String(s).toLowerCase().replace(/^\*\./, '')))].sort();
  const findings = [];
  let sprawl = 0;
  if (names.length > 40) sprawl = 12;
  else if (names.length > 15) sprawl = 8;
  else if (names.length > 5) sprawl = 4;
  if (names.length) {
    findings.push({
      id: 'certs-count',
      title: `${names.length} name${names.length === 1 ? '' : 's'} appeared in public certificate logs`,
      severity: sprawl >= 8 ? 'medium' : 'info',
      points: sprawl,
      detail: 'Certificate Transparency is a public diary of HTTPS certificates. Anyone can use it to discover hostnames you may have forgotten, including staging and admin sites.',
      fix: 'Look through the list. Turn off hostnames you do not use, require sign-in on anything private, and do not put internal names on a public certificate if you can avoid it.',
      source: 'crt.sh (Certificate Transparency)',
      extra: names,
    });
  }
  const sensitive = names.filter((n) => SENSITIVE_HOST.test(n + (n.includes('.') ? '' : '.x')));
  // SENSITIVE_HOST expects a dot; for bare labels add a trailing dot check
  const sensitive2 = names.filter((n) => {
    const host = n.split('.')[0];
    return /^(admin|staging|stage|dev|test|vpn|phpmyadmin|jenkins|grafana|kibana|git|gitlab|backup|db|database|mailadmin|cpanel|webmail|intranet|internal)$/i.test(host);
  });
  const hits = [...new Set(sensitive2)];
  if (hits.length) {
    findings.push({
      id: 'certs-sensitive',
      title: `Certificate logs include sensitive-looking hostnames: ${hits.slice(0, 8).join(', ')}${hits.length > 8 ? '…' : ''}`,
      severity: 'high',
      points: clamp(hits.length * 5, 5, 20),
      detail: 'Names like admin, staging, vpn, or jenkins in a public certificate tell a stranger where to look. The certificate is public even if the site itself is not linked from your homepage.',
      fix: 'If a hostname should stay private, take it off the public internet, require strong sign-in and HTTPS, and avoid putting internal names on publicly logged certificates.',
      source: 'crt.sh (Certificate Transparency)',
      extra: hits,
    });
  }
  return findings;
}

export function waybackFindings(wayback) {
  if (!wayback || !Array.isArray(wayback.urls)) return [];
  const urls = wayback.urls;
  const findings = [];
  if (urls.length) {
    findings.push({
      id: 'wayback-count',
      title: `${urls.length} archived path${urls.length === 1 ? '' : 's'} ${urls.length === 1 ? 'was' : 'were'} found`,
      severity: 'info',
      points: 0,
      detail: 'The Internet Archive keeps snapshots of pages even after you take them down. That can include old products, staff directories, or forgotten files.',
      fix: 'Browse the list. If something sensitive was ever public, treat it as still public, rotate any secrets that appeared there, and ask the Internet Archive about exclusion if you have a legitimate reason.',
      source: 'Wayback Machine',
      extra: urls.slice(0, 80),
    });
  }
  const sensitive = urls.filter((u) => SENSITIVE_PATH.test(String(u.original || u.url || u)));
  if (sensitive.length) {
    findings.push({
      id: 'wayback-sensitive',
      title: `Archived snapshots include sensitive-looking paths (${sensitive.length})`,
      severity: 'high',
      points: clamp(sensitive.length * 8, 8, 24),
      detail: 'Old copies of admin logins, backups, or git folders may still be in the archive even if you deleted them from the live site.',
      fix: 'Assume anything that was once public can still be read. Rotate credentials and keys, remove leftover files from the live server, and check whether those snapshots still expose anything useful to a stranger.',
      source: 'Wayback Machine',
      extra: sensitive.slice(0, 40),
    });
  }
  return findings;
}

export function scoreExposure(input = {}) {
  const findings = [];
  const missing = [];
  const checked = {
    password: Boolean(input.password && input.password.checked),
    internetdb: input.internetdb == null ? false : !input.internetdb.error,
    dns: input.dns == null ? false : !input.dns.error,
    certs: input.certs == null ? false : !input.certs.error,
    wayback: input.wayback == null ? false : !input.wayback.error,
  };

  if (input.password && input.password.checked) findings.push(...passwordFindings(input.password));

  if (input.internetdb) {
    if (input.internetdb.error) missing.push({ id: 'internetdb', reason: input.internetdb.error });
    else {
      findings.push(...portFindings(input.internetdb.ports || []));
      findings.push(...vulnFindings(input.internetdb.vulns || []));
      findings.push(...tagFindings(input.internetdb.tags || []));
      if ((!input.internetdb.ports || input.internetdb.ports.length === 0) && !(input.internetdb.vulns || []).length) {
        findings.push({
          id: 'internetdb-clean',
          title: 'InternetDB has no open ports on file for this address',
          severity: 'ok',
          points: 0,
          detail: 'That can mean the address is quiet, newly used, or simply not in the most recent scan. It is a good sign, not a guarantee.',
          fix: 'Keep services you do not need turned off, and scan again after you make changes.',
          source: 'Shodan InternetDB',
        });
      }
    }
  }

  if (input.dns) {
    if (input.dns.error) missing.push({ id: 'dns', reason: input.dns.error });
    else findings.push(...dnsFindings(input.dns));
  }

  if (input.certs) {
    if (input.certs.error) missing.push({ id: 'certs', reason: input.certs.error });
    else findings.push(...certFindings(input.certs));
  } else if (input.expectCerts) {
    missing.push({ id: 'certs', reason: 'not-run' });
  }

  if (input.wayback) {
    if (input.wayback.error) missing.push({ id: 'wayback', reason: input.wayback.error });
    else findings.push(...waybackFindings(input.wayback));
  }

  const points = findings.reduce((sum, f) => sum + (Number(f.points) || 0), 0);
  const score = clamp(Math.round(points), 0, 100);
  return {
    score,
    label: exposureLabel(score),
    findings,
    missing,
    complete: missing.length === 0,
    points,
    checked,
  };
}

export function normalizeDomain(raw) {
  if (!raw) return null;
  let s = String(raw).trim().toLowerCase();
  s = s.replace(/^https?:\/\//, '');
  s = s.replace(/^\/\//, '');
  s = s.split('/')[0];
  s = s.split('?')[0];
  s = s.split('#')[0];
  s = s.replace(/:\d+$/, '');
  s = s.replace(/\.$/, '');
  if (!s || s.length > 253) return null;
  if (s === 'localhost') return s;
  if (!/^[a-z0-9.-]+$/.test(s)) return null;
  if (s.startsWith('.') || s.endsWith('.') || s.includes('..')) return null;
  const labels = s.split('.');
  if (labels.some((l) => !l || l.length > 63 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l))) return null;
  if (labels.length < 2 && s !== 'localhost') return null;
  return s;
}

export function parseIPv4(raw) {
  const s = String(raw).trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts.join('.');
}

export function parseIPv6(raw) {
  const s = String(raw).trim();
  if (!s || s.includes(' ')) return null;
  if (!/^[0-9a-fA-F:]+$/.test(s) || !s.includes(':')) return null;
  // Very small validator: at most one '::', hex groups of 1-4 chars.
  if ((s.match(/::/g) || []).length > 1) return null;
  const sides = s.split('::');
  const ok = (part) => !part || part.split(':').every((g) => g.length > 0 && g.length <= 4 && /^[0-9a-fA-F]+$/.test(g));
  if (!sides.every(ok)) return null;
  const groups = s.includes('::')
    ? (sides[0] ? sides[0].split(':').length : 0) + (sides[1] ? sides[1].split(':').length : 0)
    : s.split(':').length;
  if (s.includes('::')) {
    if (groups > 7) return null;
  } else if (groups !== 8) return null;
  return s.toLowerCase();
}

export function parseIP(raw) {
  return parseIPv4(raw) || parseIPv6(raw);
}

function ipv4Num(ip) {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

function inCidr(ip, cidr) {
  const [base, bits] = cidr.split('/');
  const mask = bits === '0' ? 0 : (0xffffffff << (32 - Number(bits))) >>> 0;
  return (ipv4Num(ip) & mask) === (ipv4Num(base) & mask);
}

export function isDocIPv4(ip) {
  const v = parseIPv4(ip);
  if (!v) return false;
  return inCidr(v, '192.0.2.0/24') || inCidr(v, '198.51.100.0/24') || inCidr(v, '203.0.113.0/24') || inCidr(v, '233.252.0.0/24');
}

export function isPrivateIPv4(ip) {
  const v = parseIPv4(ip);
  if (!v) return false;
  return inCidr(v, '10.0.0.0/8') || inCidr(v, '172.16.0.0/12') || inCidr(v, '192.168.0.0/16') || inCidr(v, '127.0.0.0/8') || inCidr(v, '169.254.0.0/16') || inCidr(v, '0.0.0.0/8') || inCidr(v, '100.64.0.0/10');
}

export function registrableDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return null;
  const parts = d.split('.');
  if (parts.length < 2) return d;
  return parts.slice(-2).join('.');
}

export function isDeniedTarget(domain) {
  const d = normalizeDomain(domain);
  if (!d) return false;
  if (DENIED_DOMAINS.has(d)) return true;
  const reg = registrableDomain(d);
  return DENIED_DOMAINS.has(reg);
}

export function isDocDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return false;
  if (DOC_DOMAINS.has(d)) return true;
  const reg = registrableDomain(d);
  return DOC_DOMAINS.has(reg);
}

export function joinTxtData(data) {
  if (Array.isArray(data)) return data.join('');
  if (typeof data === 'string') return data.replace(/"/g, '');
  return String(data || '');
}

export function collectTxt(answers) {
  if (!Array.isArray(answers)) return [];
  return answers
    .filter((a) => a && (a.type === 16 || a.type === 'TXT'))
    .map((a) => joinTxtData(a.data));
}
