/* Talks to OSV (https://osv.dev), a free public vulnerability database. */
(function (root) {
  'use strict';

  const API = 'https://api.osv.dev/v1/';
  const BATCH = 500;
  const AT_ONCE = 8;

  async function getJson(fetcher, path, body) {
    const response = await fetcher(API + path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : undefined);
    if (!response.ok) throw new Error(`The vulnerability database answered with status ${response.status}.`);
    return response.json();
  }

  // Any failure throws. A half-finished lookup must never look like "all clear".
  async function lookUp(packages, onProgress, fetcher) {
    const go = fetcher || root.fetch.bind(root);
    const ids = new Map(packages.map((p) => [p, new Set()]));
    let waiting = packages.map((pkg) => ({ pkg }));
    while (waiting.length) {
      const batch = waiting.slice(0, BATCH);
      waiting = waiting.slice(BATCH);
      const queries = batch.map(({ pkg, token }) => ({ package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version, ...(token ? { page_token: token } : {}) }));
      const { results } = await getJson(go, 'querybatch', { queries });
      if (!Array.isArray(results) || results.length !== batch.length) throw new Error('The vulnerability database sent an incomplete answer.');
      results.forEach((r, i) => {
        for (const v of r.vulns || []) ids.get(batch[i].pkg).add(v.id);
        if (r.next_page_token) waiting.push({ pkg: batch[i].pkg, token: r.next_page_token });
      });
    }
    const todo = [...new Set([...ids.values()].flatMap((s) => [...s]))];
    const total = todo.length;
    const records = new Map();
    await Promise.all(Array.from({ length: Math.min(AT_ONCE, total) }, async () => {
      while (todo.length) {
        const id = todo.pop();
        records.set(id, await getJson(go, `vulns/${encodeURIComponent(id)}`));
        if (onProgress) onProgress(records.size, total);
      }
    }));
    return (pkg) => [...ids.get(pkg)].map((id) => records.get(id));
  }

  const api = { lookUp };
  root.FixFirst = Object.assign(root.FixFirst || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
