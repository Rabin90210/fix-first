/* A small example project with old packages, in package-lock.json form. */
(function (root) {
  'use strict';
  const sample = JSON.stringify({
    name: 'example-shop',
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { lodash: '4.17.15', ms: '2.1.3' }, devDependencies: { semver: '7.3.5' } },
      'node_modules/lodash': { version: '4.17.15' },
      'node_modules/minimist': { version: '1.2.0' },
      'node_modules/ms': { version: '2.1.3' },
      'node_modules/semver': { version: '7.3.5', dev: true },
    },
  }, null, 2);
  root.FixFirst = Object.assign(root.FixFirst || {}, { sample });
  if (typeof module !== 'undefined') module.exports = { sample };
})(typeof window !== 'undefined' ? window : globalThis);
