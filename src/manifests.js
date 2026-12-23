/* Reads package lists into { name, version, ecosystem, direct, dev }. */
(function (root) {
  'use strict';

  // direct: true, false, or null when the file does not say
  const item = (ecosystem, name, version, direct, dev) => ({ ecosystem, name, version, direct, dev: Boolean(dev) });

  function readLock(json) {
    const out = [];
    if (json.packages) { // lock file versions 2 and 3
      const main = json.packages[''] || {};
      const own = new Set(['dependencies', 'devDependencies', 'optionalDependencies'].flatMap((k) => Object.keys(main[k] || {})));
      for (const [path, p] of Object.entries(json.packages)) {
        const at = path.lastIndexOf('node_modules/');
        if (at < 0 || p.link || !p.version) continue;
        const folder = path.slice(at + 13);
        out.push(item('npm', p.name || folder, p.version, at === 0 && own.has(folder), p.dev || p.devOptional));
      }
      return out;
    }
    (function walk(deps) { // version 1 does not say which ones are direct
      for (const [name, p] of Object.entries(deps || {})) {
        if (/^\d/.test(p.version || '')) out.push(item('npm', name, p.version, null, p.dev));
        walk(p.dependencies);
      }
    }(json.dependencies));
    return out;
  }

  function readPackageJson(json, skipped) {
    const out = [];
    for (const [key, dev] of [['dependencies', false], ['optionalDependencies', false], ['devDependencies', true]]) {
      for (const [name, range] of Object.entries(json[key] || {})) {
        const m = /^\s*(?:\^|~|>=|=|v)?\s*(\d+(?:\.\d+){0,2}(?:-[\w.]+)?)\s*$/.exec(String(range));
        if (m) out.push(item('npm', name, m[1].split('.').concat('0', '0').slice(0, Math.max(3, m[1].split('.').length)).join('.'), true, dev));
        else skipped.push(`${name} (${range})`);
      }
    }
    return out;
  }

  function readRequirements(text, skipped) {
    const out = [];
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.replace(/(?:^|\s)#.*$/, '').split(';')[0].replace(/\s--hash.*$|\\$/g, '').trim();
      if (!line || line.startsWith('-')) continue;
      const m = /^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)$/.exec(line);
      if (m) out.push(item('PyPI', m[1].toLowerCase().replace(/[-_.]+/g, '-'), m[2], null, false));
      else skipped.push(line.slice(0, 80));
    }
    return out;
  }

  function readGoMod(text) {
    const out = [];
    let inside = false;
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (/^require\s*\($/.test(line)) { inside = true; continue; }
      if (line === ')') { inside = false; continue; }
      const m = /^(?:require\s+)?(\S+)\s+v(\S+)(\s*\/\/\s*indirect)?/.exec(line);
      if (m && (inside || line.startsWith('require '))) out.push(item('Go', m[1], m[2], !m[3], false));
    }
    return out;
  }

  function parseManifest(text) {
    const skipped = [];
    let kind;
    let found;
    let exact = true;
    if (text.trim().startsWith('{')) {
      let json;
      try {
        json = JSON.parse(text);
      } catch (e) {
        throw new Error('This looks like a JSON file, but it is cut off or damaged.');
      }
      if (json.lockfileVersion || json.packages) {
        kind = 'package-lock.json';
        found = readLock(json);
      } else if (json.dependencies || json.devDependencies || json.optionalDependencies) {
        kind = 'package.json';
        found = readPackageJson(json, skipped);
        exact = false;
      } else {
        throw new Error('No dependencies found. Use package-lock.json, package.json, requirements.txt or go.mod.');
      }
    } else if (/^module\s+\S+/m.test(text) && /^\s*(?:go\s+\d|require\b)/m.test(text)) {
      kind = 'go.mod';
      found = readGoMod(text);
    } else {
      kind = 'requirements.txt';
      found = readRequirements(text, skipped);
      if (!found.length) throw new Error('No packages with exact versions found. Use package-lock.json, package.json, requirements.txt or go.mod.');
    }
    // The same version installed twice is one problem. Keep the most exposed copy.
    const unique = new Map();
    for (const p of found) {
      const key = `${p.name}@${p.version}`;
      const old = unique.get(key);
      if (!old) unique.set(key, { ...p });
      else {
        old.direct = old.direct || p.direct;
        old.dev = old.dev && p.dev;
      }
    }
    return { kind, exact, packages: [...unique.values()], skipped };
  }

  const api = { parseManifest };
  root.FixFirst = Object.assign(root.FixFirst || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
