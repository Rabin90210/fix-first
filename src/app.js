/* The page. */
(function () {
  'use strict';

  const { parseManifest, rank, command, lookUp, sample } = window.FixFirst;
  const MAX_BYTES = 20 * 1024 * 1024;
  const MAX_PACKAGES = 5000;
  const $ = (id) => document.getElementById(id);
  const SVG = 'http://www.w3.org/2000/svg';
  // Different shapes as well as colors, so color is never the only signal.
  const ICONS = { good: 'M3 9l4 4 8-9', warn: 'M9 2v8M9 14v1', bad: 'M4 4l10 10M14 4L4 14' };

  // Untrusted text is only ever added as text, never as HTML.
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    Object.assign(node, props);
    node.append(...children);
    return node;
  }

  function icon(kind, label) {
    const svg = document.createElementNS(SVG, 'svg');
    const path = document.createElementNS(SVG, 'path');
    for (const [k, v] of Object.entries({ viewBox: '0 0 18 18', class: `icon ${kind}`, role: 'img', 'aria-label': label })) svg.setAttribute(k, v);
    for (const [k, v] of Object.entries({ d: ICONS[kind], fill: 'none', stroke: 'currentColor', 'stroke-width': '2.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })) path.setAttribute(k, v);
    svg.append(path);
    return svg;
  }

  const GROUPS = {
    now: ['Fix now', 'Critical or high, in packages your app runs with.'],
    soon: ['Fix soon', 'Medium, or serious but only in development tools.'],
    later: ['When you can', 'Low severity, or minor problems in development tools.'],
  };
  const TONE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'warn', unknown: 'warn' };
  const plural = (n, word) => `${n.toLocaleString('en')} ${word}${n === 1 ? '' : 's'}`;
  const capital = (s) => s[0].toUpperCase() + s.slice(1);

  function say(id, text) {
    $(id).textContent = text;
    $(id).hidden = !text;
  }

  function describe(row) {
    const parts = [`${capital(row.severity === 'unknown' ? 'unrated' : row.severity)} severity`];
    if (row.dev) parts.push('development only');
    if (row.direct === false) parts.push('brought in by another package');
    return parts.join(', ');
  }

  function renderRow(row) {
    const cmd = command(row);
    const node = el('div', { className: 'pkg' },
      el('div', { className: 'pkg-head' },
        icon(TONE[row.severity], capital(row.severity)),
        el('div', {}, el('strong', { textContent: `${row.name} ${row.version}` }), el('span', { className: 'muted', textContent: describe(row) })),
        el('div', { className: 'upgrade' }, row.target ? el('strong', { textContent: `Update to ${row.target}` }) : el('strong', { textContent: 'No fix yet' }),
          el('div', { className: 'muted', textContent: row.bigJump ? 'May need code changes' : '' }))));
    if (cmd) node.append(el('code', { textContent: cmd }));
    else if (row.target && row.ecosystem === 'npm') node.append(el('code', { textContent: 'npm audit fix' }));
    const list = el('ul', { className: 'vulns' }, ...row.vulns.map((v) => el('li', {},
      el('div', { textContent: v.summary }),
      el('span', { className: 'muted', textContent: `${capital(v.severity)}. ${v.fix ? `Fixed in ${v.fix}` : 'No fix yet'}. ` }),
      el('a', { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`, target: '_blank', rel: 'noopener noreferrer', textContent: v.cve || v.id }))));
    node.append(el('details', {}, el('summary', { textContent: plural(row.vulns.length, 'known flaw') }), list));
    return node;
  }

  function render(manifest, rows) {
    const urgent = rows.filter((r) => r.when === 'now').length;
    const title = !rows.length ? 'No known vulnerabilities' : urgent ? `Fix ${plural(urgent, 'package')} now, starting with ${rows[0].name}` : `Nothing urgent, but ${plural(rows.length, 'package')} could be updated`;
    const notes = [`Checked ${plural(manifest.packages.length, 'package')} from ${manifest.kind}. ${rows.length ? `${plural(rows.length, 'package')} with ${plural(rows.reduce((n, r) => n + r.vulns.length, 0), 'known flaw')}.` : ''}`];
    if (!manifest.exact) notes.push('This file gives version ranges, so the lowest allowed version was checked. Use package-lock.json for what is really installed.');
    if (manifest.skipped.length) notes.push(`Not checked, because there is no exact version: ${manifest.skipped.slice(0, 5).join(', ')}${manifest.skipped.length > 5 ? ` and ${manifest.skipped.length - 5} more` : ''}.`);
    const box = $('result');
    box.replaceChildren(el('div', {}, el('p', { className: `verdict ${urgent ? 'bad' : rows.length ? '' : 'good'}`, textContent: title }), ...notes.map((t) => el('p', { className: 'muted', textContent: t }))));
    for (const [key, [name, why]] of Object.entries(GROUPS)) {
      const group = rows.filter((r) => r.when === key);
      if (group.length) box.append(el('section', { className: 'group' }, el('h2', { textContent: name }), el('p', { className: 'muted', textContent: why }), ...group.map(renderRow)));
    }
    box.hidden = false;
  }

  async function run() {
    say('error', '');
    $('result').hidden = true;
    $('go').disabled = true;
    $('sample').disabled = true;
    try {
      const manifest = parseManifest($('input').value);
      if (manifest.packages.length > MAX_PACKAGES) throw new Error(`That is over the limit of ${plural(MAX_PACKAGES, 'package')}.`);
      say('status', `Checking ${plural(manifest.packages.length, 'package')}…`);
      const vulnsOf = await lookUp(manifest.packages, (done, total) => say('status', `Reading details: ${done} of ${total}`));
      render(manifest, rank(manifest.packages, vulnsOf));
    } catch (error) {
      say('error', error instanceof TypeError ? 'The vulnerability database could not be reached. Check your connection and try again.' : error.message);
    }
    say('status', '');
    $('go').disabled = false;
    $('sample').disabled = false;
  }

  $('form').addEventListener('submit', (e) => { e.preventDefault(); run(); });
  $('sample').addEventListener('click', () => { $('input').value = sample; run(); });
  $('open').addEventListener('click', () => $('file').click());
  $('file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > MAX_BYTES) say('error', 'That file is over the 20 MB limit.');
    else {
      $('input').value = await file.text();
      run();
    }
    e.target.value = '';
  });
}());
