# Fix First

Finds packages with known vulnerabilities in a project, and shows which to update first.

![An example project with three vulnerable packages, in order of urgency](docs/screenshot.png)

## Try it

**[Open the live demo](https://rabin90210.github.io/fix-first/)** and choose **Example project**, or paste your own file. You can also download the repository and open `index.html`. There is nothing to install.

It reads `package-lock.json`, `package.json`, `requirements.txt` and `go.mod`. New vulnerabilities are published all the time, so results change.

## How it decides the order

A long list of vulnerabilities is hard to act on, so each package gets one action:

| Group | What goes in it |
|---|---|
| **Fix now** | Critical or high severity, in packages the app runs with |
| **Fix soon** | Medium or unrated severity, or serious flaws in development tools |
| **When you can** | Low severity, or minor flaws in development tools |

Within a group, the worst comes first, then packages you chose yourself, then ones with a fix.

The suggested version clears every listed flaw that has a fix. The page warns you when the update is a big version jump that may need code changes.

## How it works

1. `src/manifests.js` reads the package list.
2. `src/osv.js` looks up each package in [OSV](https://osv.dev), a free public database.
3. `src/rank.js` joins duplicate reports of the same flaw, works out severity and the version to update to, and sorts the results. It calculates CVSS 3 scores itself when no rating is published.

## Security decisions

- **Only names and versions are sent.** The rest of the file stays on your computer. If your project uses private packages, their names are sent too.
- **A failed lookup is never shown as "no vulnerabilities".** Any error stops the check and says so.
- **Suggested commands are safe to copy.** Package names come from the file, so names with unusual characters are never placed in a command.
- A Content Security Policy allows background requests to OSV only, and all text is added as plain text, not HTML.

## Limitations

- It finds known flaws in packages, not mistakes in your own code.
- It cannot tell whether your app uses the vulnerable part of a package.
- CVSS 4 scores are not calculated, so a flaw rated only that way shows as unrated.
- `package.json` gives version ranges, so the lowest allowed version is checked.
- Test after updating. The suggested version may change how a package behaves.

## Tests

Needs Node.js 20 or later. The tests use shortened copies of real OSV records and do not need the internet.

```bash
npm test
```

## License

MIT
