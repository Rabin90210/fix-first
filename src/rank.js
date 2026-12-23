/* Turns vulnerability records into one clear action per package, in order. */
(function (root) {
  'use strict';

  const LEVELS = ['unknown', 'low', 'medium', 'high', 'critical'];

  function splitVersion(v) {
    const m = /^v?(?:\d+!)?(\d+(?:\.\d+)*)(.*)$/.exec(String(v).split('+')[0]);
    if (!m) return { nums: [0], pre: '' };
    const post = /^[.-]?post/i.test(m[2]);
    return { nums: m[1].split('.').map(Number), pre: post ? '' : m[2].replace(/^[-.]/, '') };
  }

  function comparePre(a, b) {
    const x = a.split('.');
    const y = b.split('.');
    for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
      if (x[i] === undefined) return -1;
      if (y[i] === undefined) return 1;
      if (x[i] === y[i]) continue;
      const nx = /^\d+$/.test(x[i]);
      const ny = /^\d+$/.test(y[i]);
      if (nx && ny) return Number(x[i]) - Number(y[i]);
      if (nx !== ny) return nx ? -1 : 1;
      return x[i] < y[i] ? -1 : 1;
    }
    return 0;
  }

  // 1.10.0 is newer than 1.9.0, and 2.0.0-beta is older than 2.0.0.
  function compareVersions(a, b) {
    const x = splitVersion(a);
    const y = splitVersion(b);
    for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i += 1) {
      const d = (x.nums[i] || 0) - (y.nums[i] || 0);
      if (d) return d;
    }
    if (!x.pre || !y.pre) return x.pre ? -1 : y.pre ? 1 : 0;
    return comparePre(x.pre, y.pre);
  }

  // CVSS 3 base score, from the published formula.
  function cvss3(vector) {
    const m = Object.fromEntries(vector.split('/').slice(1).map((p) => p.split(':')));
    const wide = m.S === 'C';
    const impactOf = { H: 0.56, L: 0.22, N: 0 };
    const pr = wide ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };
    const iss = 1 - (1 - impactOf[m.C]) * (1 - impactOf[m.I]) * (1 - impactOf[m.A]);
    const impact = wide ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
    const ease = 8.22 * { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV] * { L: 0.77, H: 0.44 }[m.AC] * pr[m.PR] * { N: 0.85, R: 0.62 }[m.UI];
    if (Number.isNaN(impact + ease)) return null;
    if (impact <= 0) return 0;
    const n = Math.round(Math.min(wide ? 1.08 * (impact + ease) : impact + ease, 10) * 100000);
    return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10; // rounds up
  }

  function severityOf(vuln) {
    const label = String((vuln.database_specific || {}).severity || '').toLowerCase().replace('moderate', 'medium');
    if (LEVELS.includes(label)) return label;
    const v3 = (vuln.severity || []).find((s) => /^CVSS:3/.test(s.score));
    const score = v3 ? cvss3(v3.score) : null;
    if (score === null) return 'unknown';
    return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  }

  const sameName = (a, b) => a.toLowerCase().replace(/[-_.]+/g, '-') === b.toLowerCase().replace(/[-_.]+/g, '-');

  // The version that ends the affected range the installed version sits in.
  function fixFor(vuln, pkg) {
    const fixes = [];
    for (const a of vuln.affected || []) {
      if (!a.package || a.package.ecosystem !== pkg.ecosystem || !sameName(a.package.name, pkg.name)) continue;
      for (const range of a.ranges || []) {
        if (range.type === 'GIT') continue;
        let open = false;
        for (const e of range.events || []) {
          if (e.introduced !== undefined) open = e.introduced === '0' || compareVersions(pkg.version, e.introduced) >= 0;
          else if (e.fixed !== undefined && open) {
            if (compareVersions(pkg.version, e.fixed) < 0) fixes.push(e.fixed);
            open = false;
          }
        }
      }
    }
    return fixes.sort(compareVersions)[0] || null;
  }

  // Databases often list one flaw under several names. Join them by alias.
  function mergeAliases(vulns) {
    const groups = [];
    for (const v of vulns) {
      const names = new Set([v.id, ...(v.aliases || [])]);
      const hits = groups.filter((g) => [...names].some((n) => g.names.has(n)));
      const merged = { names, items: [v] };
      for (const g of hits) {
        g.names.forEach((n) => merged.names.add(n));
        merged.items.unshift(...g.items);
        groups.splice(groups.indexOf(g), 1);
      }
      groups.push(merged);
    }
    return groups;
  }

  function isBigJump(from, to) {
    const a = splitVersion(from).nums;
    const b = splitVersion(to).nums;
    return a[0] !== b[0] || (a[0] === 0 && (a[1] || 0) !== (b[1] || 0)); // 0.x can break in any minor release
  }

  function rank(packages, vulnsOf) {
    const rows = [];
    for (const pkg of packages) {
      const list = mergeAliases(vulnsOf(pkg).filter((v) => !v.withdrawn)).map(({ names, items }) => {
        const best = [...items].sort((a, b) => LEVELS.indexOf(severityOf(b)) - LEVELS.indexOf(severityOf(a)))[0];
        const fixes = items.map((v) => fixFor(v, pkg)).filter(Boolean).sort(compareVersions);
        const all = [...names];
        return {
          id: best.id,
          cve: all.find((n) => n.startsWith('CVE-')) || '',
          summary: best.summary || (items.find((v) => v.summary) || {}).summary || 'No summary was published.',
          severity: severityOf(best),
          fix: fixes[fixes.length - 1] || null,
        };
      }).sort((a, b) => LEVELS.indexOf(b.severity) - LEVELS.indexOf(a.severity));
      if (!list.length) continue;
      const target = list.map((v) => v.fix).filter(Boolean).sort(compareVersions).pop() || null;
      const severity = list[0].severity;
      const serious = ['critical', 'high'].includes(severity);
      // Tools that never ship with the app are a smaller risk.
      const when = serious && !pkg.dev ? 'now' : (serious || severity === 'medium' || severity === 'unknown') && !(pkg.dev && !serious) ? 'soon' : 'later';
      rows.push({ ...pkg, vulns: list, severity, target, unfixed: list.filter((v) => !v.fix).length, bigJump: target ? isBigJump(pkg.version, target) : false, when });
    }
    const order = ['now', 'soon', 'later'];
    // Within a group: worst first, then direct, then fixable, then most flaws.
    return rows.sort((a, b) => order.indexOf(a.when) - order.indexOf(b.when)
      || LEVELS.indexOf(b.severity) - LEVELS.indexOf(a.severity)
      || Number(b.direct === true) - Number(a.direct === true)
      || Number(Boolean(b.target)) - Number(Boolean(a.target))
      || b.vulns.length - a.vulns.length
      || (a.name < b.name ? -1 : 1));
  }

  // Names come from an uploaded file, so only plain ones go into a command.
  function command(row) {
    if (!row.target || !/^(?:@[\w.-]+\/)?[\w.-]+$/.test(row.name) || row.name.startsWith('-') || !/^[\w.+-]+$/.test(row.target)) {
      return row.ecosystem === 'Go' && row.target && /^[\w./-]+$/.test(row.name) && !row.name.startsWith('-') && /^[\w.+-]+$/.test(row.target) ? `go get ${row.name}@v${row.target}` : '';
    }
    if (row.ecosystem === 'npm') return row.direct === false ? '' : `npm install ${row.dev ? '--save-dev ' : ''}${row.name}@${row.target}`;
    if (row.ecosystem === 'PyPI') return `pip install "${row.name}>=${row.target}"`;
    return '';
  }

  const api = { rank, command, compareVersions, cvss3, severityOf, fixFor };
  root.FixFirst = Object.assign(root.FixFirst || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
