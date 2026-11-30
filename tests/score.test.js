import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  clamp, exposureLabel, passwordPoints, passwordFindings, portFindings,
  vulnFindings, tagFindings, parseSpf, parseDmarc, dnsFindings, certFindings,
  waybackFindings, scoreExposure, normalizeDomain, parseIP, parseIPv4, parseIPv6,
  isDocIPv4, isPrivateIPv4, isDeniedTarget, isDocDomain, collectTxt, joinTxtData,
  registrableDomain,
} from '../js/score.js';
import { sha1Hex, splitHash, findPwnedCount } from '../js/crypto.js';
import { DEMO } from '../js/demo.js';

test('clamp', () => {
  assert.equal(clamp(10, 0, 100), 10);
  assert.equal(clamp(-4, 0, 100), 0);
  assert.equal(clamp(140, 0, 100), 100);
});

test('exposure labels', () => {
  assert.equal(exposureLabel(0).id, 'low');
  assert.equal(exposureLabel(19).id, 'low');
  assert.equal(exposureLabel(20).id, 'moderate');
  assert.equal(exposureLabel(39).id, 'moderate');
  assert.equal(exposureLabel(40).id, 'high');
  assert.equal(exposureLabel(69).id, 'high');
  assert.equal(exposureLabel(70).id, 'critical');
  assert.equal(exposureLabel(100).id, 'critical');
});

test('password points scale with prevalence', () => {
  assert.equal(passwordPoints(0), 0);
  assert.equal(passwordPoints(1), 20);
  assert.equal(passwordPoints(10), 20);
  assert.equal(passwordPoints(11), 30);
  assert.equal(passwordPoints(1000), 30);
  assert.equal(passwordPoints(1001), 40);
  assert.equal(passwordPoints(100000), 40);
  assert.equal(passwordPoints(100001), 50);
});

test('clean password is an ok finding with no points', () => {
  const f = passwordFindings({ checked: true, pwned: false, count: 0 });
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'ok');
  assert.equal(f[0].points, 0);
});

test('pwned password is a high or critical finding', () => {
  const f = passwordFindings({ checked: true, pwned: true, count: 9853652 });
  assert.equal(f[0].severity, 'critical');
  assert.equal(f[0].points, 50);
  assert.match(f[0].fix, /password manager/i);
});

test('unchecked password contributes nothing', () => {
  assert.deepEqual(passwordFindings(null), []);
  assert.deepEqual(passwordFindings({ checked: false, pwned: true, count: 9 }), []);
});

test('dangerous ports outrank HTTPS', () => {
  const f = portFindings([443, 22, 3306, 23, 443]);
  const ids = f.map((x) => x.id);
  assert.ok(ids.includes('port-23'));
  assert.ok(ids.includes('port-3306'));
  assert.equal(f.find((x) => x.id === 'port-23').severity, 'critical');
  assert.equal(f.find((x) => x.id === 'port-23').points, 24);
  assert.equal(f.find((x) => x.id === 'port-443').points, 0);
  assert.equal(f.find((x) => x.id === 'port-443').severity, 'info');
  // de-duped
  assert.equal(f.filter((x) => x.id === 'port-443').length, 1);
});

test('unknown ports are info with a small penalty', () => {
  const f = portFindings([9999]);
  assert.equal(f[0].severity, 'info');
  assert.equal(f[0].points, 2);
});

test('CVE findings cap at 30 points', () => {
  const many = vulnFindings(Array.from({ length: 20 }, (_, i) => `CVE-2021-${1000 + i}`));
  assert.equal(many[0].points, 30);
  assert.equal(many[0].severity, 'critical');
  const one = vulnFindings(['CVE-2021-41773']);
  assert.equal(one[0].points, 8);
  assert.equal(one[0].severity, 'high');
});

test('tags distinguish danger from warnings', () => {
  const d = tagFindings(['compromised', 'self-signed']);
  assert.equal(d.find((x) => x.id === 'tags-danger').points, 20);
  assert.equal(d.find((x) => x.id === 'tags-warn').points, 6);
  assert.deepEqual(tagFindings([]), []);
});

test('SPF parser handles split TXT and qualifiers', () => {
  assert.equal(parseSpf([]).present, false);
  assert.equal(parseSpf(['v=spf1 include:_spf.google.com ~all']).all, '~');
  assert.equal(parseSpf(['v=spf1 +all']).all, '+');
  assert.equal(parseSpf(['v=spf1 ?all']).all, '?');
  assert.equal(parseSpf(['v=spf1 -all']).all, '-');
  const split = parseSpf([['v=spf1 include:example.com ', '~all']]);
  assert.equal(split.present, true);
  assert.equal(split.all, '~');
});

test('DMARC parser reads policy', () => {
  assert.equal(parseDmarc([]).present, false);
  assert.equal(parseDmarc(['v=DMARC1; p=none; rua=mailto:a@b.com']).policy, 'none');
  assert.equal(parseDmarc(['v=DMARC1; p=quarantine']).policy, 'quarantine');
  assert.equal(parseDmarc(['v=DMARC1; p=reject']).policy, 'reject');
});

test('DNS findings cover missing and weak policies', () => {
  const missing = dnsFindings({ mx: true, spf: { present: false }, dmarc: { present: false }, dkim: { checked: true, found: false, selectorsTried: ['default'] } });
  const ids = missing.map((f) => f.id);
  assert.ok(ids.includes('dns-spf-missing'));
  assert.ok(ids.includes('dns-dmarc-missing'));
  assert.ok(ids.includes('dns-dkim-missing'));
  assert.equal(missing.find((f) => f.id === 'dns-spf-missing').points, 12);

  const strong = dnsFindings({
    mx: true,
    spf: { present: true, all: '-', raw: 'v=spf1 -all' },
    dmarc: { present: true, policy: 'reject', raw: 'v=DMARC1; p=reject' },
    dkim: { checked: true, found: true, selectors: ['google'] },
  });
  assert.ok(strong.some((f) => f.id === 'dns-dmarc-reject' && f.points === 0));
  assert.ok(strong.some((f) => f.id === 'dns-dkim-found' && f.points === 0));
  assert.ok(!strong.some((f) => f.points > 0));

  const none = dnsFindings({ mx: false, spf: { present: false }, dmarc: { present: false } });
  assert.equal(none[0].id, 'dns-nomail');
  assert.equal(none[0].points, 0);
});

test('certificate findings flag sensitive hostnames and sprawl', () => {
  const small = certFindings({ subdomains: ['example.com', 'www.example.com'] });
  assert.equal(small[0].points, 0);
  const sprawl = certFindings({ subdomains: Array.from({ length: 20 }, (_, i) => `s${i}.example.com`).concat(['admin.example.com', 'vpn.example.com']) });
  assert.ok(sprawl.find((f) => f.id === 'certs-count').points >= 8);
  const sens = sprawl.find((f) => f.id === 'certs-sensitive');
  assert.ok(sens);
  assert.ok(sens.extra.includes('admin.example.com'));
  assert.ok(sens.points >= 10);
});

test('wayback findings flag forgotten admin and backup paths', () => {
  const f = waybackFindings({
    urls: [
      { original: 'https://example.com/' },
      { original: 'http://example.com/admin/login.php' },
      { original: 'http://example.com/backup/site.sql' },
      { original: 'http://example.com/.git/config' },
    ],
  });
  assert.ok(f.some((x) => x.id === 'wayback-count' && x.points === 0));
  const sens = f.find((x) => x.id === 'wayback-sensitive');
  assert.equal(sens.severity, 'high');
  assert.equal(sens.points, 24); // 3 * 8, capped at 24
});

test('demo data produces a high or critical score with plain-English fixes', () => {
  const result = scoreExposure(DEMO);
  assert.ok(result.score >= 70, `expected high demo score, got ${result.score}`);
  assert.equal(result.label.id, 'critical');
  assert.equal(result.complete, true);
  const ids = result.findings.map((f) => f.id);
  assert.ok(ids.includes('password-pwned'));
  assert.ok(ids.includes('port-3306'));
  assert.ok(ids.includes('cves'));
  assert.ok(ids.includes('dns-dmarc-missing'));
  assert.ok(ids.includes('certs-sensitive'));
  assert.ok(ids.includes('wayback-sensitive'));
  for (const f of result.findings) {
    assert.ok(f.fix && f.fix.length > 20, `fix too short on ${f.id}`);
    assert.ok(f.title && f.detail);
  }
});

test('partial scans are marked incomplete and still score what is known', () => {
  const result = scoreExposure({
    internetdb: { error: 'This browser blocked the InternetDB request (CORS or network).' },
    dns: { mx: true, spf: { present: false }, dmarc: { present: false } },
  });
  assert.equal(result.complete, false);
  assert.ok(result.missing.some((m) => m.id === 'internetdb'));
  assert.ok(result.findings.some((f) => f.id === 'dns-spf-missing'));
  assert.ok(result.score >= 12);
});

test('quiet internetdb host gets a clean finding', () => {
  const result = scoreExposure({ internetdb: { ports: [], vulns: [], tags: [] } });
  assert.ok(result.findings.some((f) => f.id === 'internetdb-clean'));
  assert.equal(result.score, 0);
});

test('normalizeDomain strips URLs and rejects junk', () => {
  assert.equal(normalizeDomain('https://WWW.Example.COM/path?q=1'), 'www.example.com');
  assert.equal(normalizeDomain('example.com.'), 'example.com');
  assert.equal(normalizeDomain('not a domain'), null);
  assert.equal(normalizeDomain('-bad.com'), null);
  assert.equal(normalizeDomain('localhost'), 'localhost');
  assert.equal(normalizeDomain(''), null);
});

test('IP parsers and documentation / private ranges', () => {
  assert.equal(parseIPv4('192.0.2.10'), '192.0.2.10');
  assert.equal(parseIPv4('192.0.2.256'), null);
  assert.equal(parseIP('2001:db8::1'), '2001:db8::1');
  assert.equal(parseIPv6('gggg::1'), null);
  assert.equal(isDocIPv4('192.0.2.10'), true);
  assert.equal(isDocIPv4('198.51.100.1'), true);
  assert.equal(isDocIPv4('203.0.113.5'), true);
  assert.equal(isDocIPv4('8.8.8.8'), false);
  assert.equal(isPrivateIPv4('10.0.0.5'), true);
  assert.equal(isPrivateIPv4('192.168.1.1'), true);
  assert.equal(isPrivateIPv4('8.8.8.8'), false);
});

test('denied and documentation targets', () => {
  assert.equal(isDeniedTarget('https://www.google.com/maps'), true);
  assert.equal(isDeniedTarget('bankofamerica.com'), true);
  assert.equal(isDeniedTarget('my-own-lab.example'), false);
  assert.equal(isDocDomain('EXAMPLE.COM'), true);
  assert.equal(isDocDomain('www.example.org'), true);
  assert.equal(isDocDomain('not-example.com'), false);
  assert.equal(registrableDomain('admin.example.com'), 'example.com');
});

test('TXT helpers join split DoH answers', () => {
  assert.equal(joinTxtData(['v=spf1 ', '~all']), 'v=spf1 ~all');
  const recs = collectTxt([
    { type: 16, data: 'v=spf1 ~all' },
    { type: 1, data: '1.2.3.4' },
  ]);
  assert.deepEqual(recs, ['v=spf1 ~all']);
});

test('SHA-1 of "password" matches the published HIBP prefix', async () => {
  const hex = await sha1Hex('password');
  assert.equal(hex, '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
  const { prefix, suffix } = splitHash(hex);
  assert.equal(prefix, '5BAA6');
  assert.equal(suffix, '1E4C9B93F3F0682250B6CF8331B7EE68FD8');
  const range = '00000DEADBEEF:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9853652\r\nFFFF:3\r\n';
  assert.equal(findPwnedCount(range, suffix), 9853652);
  assert.equal(findPwnedCount(range, 'NOPE'), 0);
});

test('score never exceeds 100', () => {
  const result = scoreExposure({
    password: { checked: true, pwned: true, count: 9e9 },
    internetdb: {
      ports: [21, 23, 22, 445, 3389, 3306, 5432, 6379, 9200, 27017, 2375, 10250, 8080],
      vulns: Array.from({ length: 10 }, (_, i) => `CVE-2020-${i}`),
      tags: ['compromised', 'malware', 'self-signed'],
    },
    dns: { mx: true, spf: { present: false }, dmarc: { present: false }, dkim: { checked: true, found: false } },
    certs: { subdomains: ['admin.example.com', 'vpn.example.com', 'jenkins.example.com', ...Array.from({ length: 50 }, (_, i) => `n${i}.example.com`)] },
    wayback: { urls: [{ original: '/.git/config' }, { original: '/backup/x.sql' }, { original: '/wp-login.php' }, { original: '/phpmyadmin/' }] },
  });
  assert.equal(result.score, 100);
  assert.ok(result.points >= 100);
});
