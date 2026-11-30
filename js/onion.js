/** Animated 3-hop onion-routing simulator. Respects prefers-reduced-motion. */

const HOPS = [
  { id: 'you', label: 'You', short: 'You', see: 'You know the destination, and you wrap the request in three layers of encryption before it leaves your device.' },
  { id: 'guard', label: 'Guard (entry)', short: 'Guard', see: 'The guard sees your IP address and the middle relay. It does not see the website you asked for.' },
  { id: 'middle', label: 'Middle relay', short: 'Middle', see: 'The middle relay sees only the guard and the exit. It does not know who you are, or where the request is going.' },
  { id: 'exit', label: 'Exit relay', short: 'Exit', see: 'The exit sees the destination and the request leaving Tor, but not your IP address. The website sees this relay, not you.' },
  { id: 'dest', label: 'The website', short: 'Site', see: 'The website sees a request from the exit relay’s address. It cannot see your IP from the path alone.' },
];

const LAYERS = [
  { name: 'Exit layer', color: 'var(--violet)' },
  { name: 'Middle layer', color: 'var(--cyan)' },
  { name: 'Guard layer', color: 'var(--gold)' },
];

export function mountOnion(root) {
  if (!root) return { destroy() {} };
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  root.innerHTML = `
    <div class="onion" data-step="0">
      <svg class="onion-svg" viewBox="0 0 720 220" role="img" aria-labelledby="onion-title onion-desc">
        <title id="onion-title">A three-hop Tor circuit</title>
        <desc id="onion-desc">A request travels from you through a guard, a middle relay, and an exit relay before it reaches a website. Each relay peels one layer of encryption.</desc>
        <defs>
          <linearGradient id="onion-line" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stop-color="#e8b86d"/>
            <stop offset="0.5" stop-color="#5eead4"/>
            <stop offset="1" stop-color="#a78bfa"/>
          </linearGradient>
        </defs>
        <path class="onion-path" d="M 70 110 C 160 110, 180 110, 210 110 S 300 110, 360 110 S 470 110, 510 110 S 600 110, 650 110" fill="none" stroke="url(#onion-line)" stroke-width="2" stroke-dasharray="4 6" opacity="0.55"/>
        <g class="onion-nodes"></g>
        <g class="onion-packet" transform="translate(70,110)">
          <circle class="pkt-l3" r="22" fill="none" stroke="#e8b86d" stroke-width="3"/>
          <circle class="pkt-l2" r="16" fill="none" stroke="#5eead4" stroke-width="3"/>
          <circle class="pkt-l1" r="10" fill="none" stroke="#a78bfa" stroke-width="3"/>
          <circle class="pkt-core" r="5" fill="#eef2f7"/>
        </g>
      </svg>
      <ol class="onion-legend"></ol>
      <p class="onion-caption" id="onionCaption" aria-live="polite"></p>
      <div class="onion-controls">
        <button type="button" class="btn" data-onion="prev">Previous hop</button>
        <button type="button" class="btn primary" data-onion="play">${reduced ? 'Step through' : 'Play'}</button>
        <button type="button" class="btn" data-onion="next">Next hop</button>
        <button type="button" class="btn" data-onion="reset">Reset</button>
      </div>
    </div>
  `;

  const svg = root.querySelector('.onion-svg');
  const nodesG = root.querySelector('.onion-nodes');
  const packet = root.querySelector('.onion-packet');
  const caption = root.querySelector('#onionCaption');
  const legend = root.querySelector('.onion-legend');
  const playBtn = root.querySelector('[data-onion="play"]');
  const xs = [70, 210, 360, 510, 650];
  const y = 110;

  HOPS.forEach((hop, i) => {
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.setAttribute('class', 'onion-node');
    g.setAttribute('data-hop', String(i));
    g.setAttribute('transform', `translate(${xs[i]},${y})`);
    g.innerHTML = `
      <circle r="28" class="onion-ring"/>
      <text text-anchor="middle" y="-40" class="onion-label">${escape(hop.short)}</text>
    `;
    nodesG.appendChild(g);
  });

  legend.innerHTML = LAYERS.map((l) => `<li><span class="swatch" style="background:${l.color}"></span>${escape(l.name)}</li>`).join('');

  let step = 0;
  let playing = false;
  let timer = 0;
  const layersAt = [3, 2, 1, 0, 0];

  function setLayerVisibility(n) {
    packet.querySelector('.pkt-l3').style.opacity = n >= 3 ? '1' : '0.12';
    packet.querySelector('.pkt-l2').style.opacity = n >= 2 ? '1' : '0.12';
    packet.querySelector('.pkt-l1').style.opacity = n >= 1 ? '1' : '0.12';
  }

  function render() {
    packet.setAttribute('transform', `translate(${xs[step]},${y})`);
    setLayerVisibility(layersAt[step]);
    caption.textContent = HOPS[step].see;
    root.querySelectorAll('.onion-node').forEach((n, i) => n.classList.toggle('is-active', i === step));
    playBtn.textContent = playing ? 'Pause' : (reduced ? 'Step through' : 'Play');
  }

  function go(n) {
    step = Math.max(0, Math.min(HOPS.length - 1, n));
    render();
  }

  function tick() {
    if (step >= HOPS.length - 1) {
      playing = false;
      render();
      return;
    }
    go(step + 1);
    if (playing) timer = window.setTimeout(tick, reduced ? 0 : 1400);
    if (reduced) playing = false;
  }

  function onClick(ev) {
    const btn = ev.target.closest('[data-onion]');
    if (!btn) return;
    const act = btn.getAttribute('data-onion');
    if (act === 'next') { playing = false; clearTimeout(timer); go(step + 1); }
    else if (act === 'prev') { playing = false; clearTimeout(timer); go(step - 1); }
    else if (act === 'reset') { playing = false; clearTimeout(timer); go(0); }
    else if (act === 'play') {
      if (reduced) { go(step + 1); return; }
      if (playing) { playing = false; clearTimeout(timer); render(); return; }
      if (step >= HOPS.length - 1) go(0);
      playing = true;
      render();
      timer = window.setTimeout(tick, 700);
    }
  }

  root.addEventListener('click', onClick);
  go(0);

  return {
    destroy() {
      playing = false;
      clearTimeout(timer);
      root.removeEventListener('click', onClick);
    },
  };
}

function escape(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}
