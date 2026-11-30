# ShadowScope

![ShadowScope cover](cover.png)

**Live app:** https://forrest-jones.github.io/shadowscope/

See yourself the way attackers do. ShadowScope is a free, in-browser exposure dashboard for assets **you own**. It reads public internet records — open ports, certificate logs, DNS, and archived pages — and turns them into an exposure score with plain-English fixes. It also teaches how the surface, deep, and dark web actually differ, including an animated three-hop Tor circuit.

There is no backend, no account, and no API key. A consent box has to be checked before any live lookup. The built-in demo uses only reserved documentation data (`192.0.2.10` and `example.com`) so judges can see a full report immediately.

## Features

- **Consent first.** Live lookups require you to confirm you own the asset, or have written permission. Well-known third-party properties are refused. Documentation domains and TEST-NET addresses fall back to the demo.
- **Password check via k-anonymity.** The password is SHA-1 hashed in the browser. Only the first five characters of that hash are sent to the Have I Been Pwned Pwned Passwords range API. The password is then cleared from the box.
- **Your public IP or your own domain.** The app can detect this browser’s public IP (ipify), then query [Shodan InternetDB](https://internetdb.shodan.io/) (free, no key) for open ports, tags, and CVE identifiers.
- **Certificate Transparency.** Public hostnames are collected from [crt.sh](https://crt.sh/). If the browser blocks the request, the report says so and links to the public search.
- **Forgotten pages.** The Wayback Machine CDX API is used to list archived paths, with a fallback to the “available” API and a calendar link.
- **Mail authentication.** DNS over HTTPS (Cloudflare, then Google) is used to check SPF, DMARC, and common DKIM selectors.
- **Exposure score.** Findings are scored and ranked, each with a plain-English fix. Partial reports are labeled when a source is blocked or times out.
- **Hidden Internet 101.** Surface vs deep vs dark web, a 3-hop onion-routing simulator, what Shodan, Censys, crt.sh, the Wayback Machine, Have I Been Pwned, and Ahmia actually index, and clear legal lines. The app links to [Ahmia](https://ahmia.fi/) and the [Tor Project](https://www.torproject.org/); it does not crawl `.onion` sites.

This is a **defensive** tool. It does not attack, exploit, or scan third parties, and it does not crawl the dark web.

## Screenshots

| Phone, demo score | Phone, findings | Phone, onion routing |
|---|---|---|
| ![Phone score](screenshots/phone-score.png) | ![Phone findings](screenshots/phone-demo.png) | ![Phone onion](screenshots/phone-onion.png) |

![Desktop demo score](screenshots/desktop-score.png)

![Desktop findings](screenshots/desktop-demo.png)

![Desktop onion routing](screenshots/desktop-onion.png)

## How a lookup works

```mermaid
flowchart LR
  You[You in the browser] --> Consent{Own this asset, or demo?}
  Consent -->|Run demo| Demo[Reserved data: 192.0.2.10 and example.com]
  Consent -->|Yes, live| APIs[Public, no-key sources]
  APIs --> HIBP[HIBP password range]
  APIs --> IDB[Shodan InternetDB]
  APIs --> DoH[DNS over HTTPS]
  APIs --> CRT[crt.sh]
  APIs --> WB[Wayback Machine]
  HIBP --> Score[Exposure score]
  IDB --> Score
  DoH --> Score
  CRT --> Score
  WB --> Score
  Demo --> Score
  Score --> Fixes[Plain-English fixes]
```

If a source is blocked by CORS, times out, or returns an error, that section is marked unavailable and the rest of the report still scores.

## Privacy

- There is no ShadowScope server and no analytics.
- A password never leaves the device; only a five-character hash prefix is sent to Have I Been Pwned.
- Live lookups go directly from your browser to the public APIs above. Those operators can see that a request was made, the same way they would if you visited their sites.
- Refreshing the page clears the report. Nothing is written to an account.

## Tech

Plain HTML, CSS, and JavaScript modules. No build step, no runtime dependencies. Mobile-first, keyboard accessible, and respectful of `prefers-reduced-motion`.

## Run locally

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000 and click **Run demo**.

## Tests

```bash
npm test
```

This runs Node’s built-in test runner against the scoring and parsing helpers in `js/score.js`, including password k-anonymity helpers, DNS/SPF/DMARC parsers, and the reserved demo data.

## Legal

Only review assets you own or have written permission to test. Using Tor is legal in the United States; many activities people carry out with it are not. This software is general education, not a professional audit and not legal advice.

## Author

Forrest Jones · [MIT License](LICENSE)
