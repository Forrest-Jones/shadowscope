/** In-browser (and Node) SHA-1 helpers for the HIBP range API. The password never leaves the device. */

export async function sha1Hex(text) {
  const bytes = new TextEncoder().encode(text);
  if (globalThis.crypto?.subtle) {
    const buf = await crypto.subtle.digest('SHA-1', bytes);
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }
  const { createHash } = await import('node:crypto');
  return createHash('sha1').update(text).digest('hex').toUpperCase();
}

export function splitHash(hex) {
  const h = String(hex).toUpperCase();
  return { prefix: h.slice(0, 5), suffix: h.slice(5) };
}

export function findPwnedCount(rangeText, suffix) {
  const target = String(suffix).trim().toUpperCase();
  if (!target) return 0;
  const text = String(rangeText || '');
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const hash = line.slice(0, colon).trim().toUpperCase();
    const count = parseInt(line.slice(colon + 1).trim(), 10);
    if (hash === target) return Number.isFinite(count) ? count : 0;
  }
  return 0;
}
