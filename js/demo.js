/** Safe, reserved documentation-range demo data. No real third-party hosts. */
export const DEMO = {
  mode: 'demo',
  notice: 'This is a demonstration using reserved documentation data (192.0.2.10 and example.com). It is not a live scan of a real network.',
  target: { kind: 'both', domain: 'example.com', ip: '192.0.2.10' },
  internetdb: {
    ip: '192.0.2.10',
    hostnames: ['www.example.com', 'mail.example.com'],
    ports: [22, 80, 443, 3306, 8080],
    cpes: ['cpe:/a:apache:http_server:2.4.49', 'cpe:/a:mysql:mysql:5.7'],
    tags: ['self-signed'],
    vulns: ['CVE-2021-41773'],
  },
  dns: {
    mx: true,
    spf: { present: true, qualifier: '~', all: '~', raw: 'v=spf1 ip4:192.0.2.10 include:_spf.example.com ~all' },
    dmarc: { present: false, policy: null, raw: null },
    dkim: { checked: true, found: false, selectors: [], selectorsTried: ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim'] },
  },
  certs: {
    subdomains: [
      'example.com',
      'www.example.com',
      'mail.example.com',
      'dev.example.com',
      'staging.example.com',
      'vpn.example.com',
      'admin.example.com',
      'api.example.com',
    ],
  },
  wayback: {
    urls: [
      { original: 'http://example.com/', timestamp: '20050301000000', status: '200' },
      { original: 'http://example.com/admin/login.php', timestamp: '20140615000000', status: '200' },
      { original: 'http://example.com/backup/site.sql', timestamp: '20161102000000', status: '200' },
      { original: 'http://example.com/.git/config', timestamp: '20180312000000', status: '200' },
      { original: 'http://www.example.com/old-wp/wp-login.php', timestamp: '20190120000000', status: '200' },
      { original: 'https://example.com/', timestamp: '20240601000000', status: '200' },
    ],
  },
  password: {
    checked: true,
    pwned: true,
    // Published, well-known sample: the password "password". Shown only in demo mode.
    count: 9853652,
    sample: 'password',
  },
};

export const DEMO_PASSWORD = 'password';
