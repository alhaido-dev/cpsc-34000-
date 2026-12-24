# CVE field guide

A one-page website that teaches cybersecurity through 33 real vulnerabilities. The page is
hardened against the methods those flaws used, and it attacks itself in the visitor's browser
to show that the defenses work.

The finished page is [`docs/index.html`](../docs/index.html): one file, no server, no packages.

## How each defense was chosen

| Learned from | What this site does | Where |
| --- | --- | --- |
| CVE-2020-11023 jQuery, CVE-2024-47875 DOMPurify | Never parses HTML. Elements are built from short lists of allowed tags and attributes, and Trusted Types make the browser refuse anything else. | `el`, `draw` in `src/guard.js`, policy in `build.mjs` |
| CVE-2021-44228 Log4Shell | Text can never run as code. | policy in `build.mjs` |
| CVE-2026-132224 Optimizely, CVE-2024-38526 polyfill.io | Loads no outside files. Only the script with the exact fingerprint in the policy runs. | policy in `build.mjs` |
| CVE-2024-34102 CosmicSting, CVE-2025-4123 Grafana | Requests, images and forms cannot be sent anywhere. | policy in `build.mjs` |
| CVE-2026-34621 Acrobat Reader, CVE-2019-10744 lodash | Reads saved data one expected field at a time and never merges it. | `readSaved` in `src/guard.js` |
| CVE-2025-55182 React2Shell | Outside text never picks a property. Lookups accept only a well-formed CVE number that is in the list. | `makeLibrary` in `src/guard.js` |
| CVE-2021-23648 sanitize-url | Links must use https and go to a listed site. | `safeLink` in `src/guard.js` |
| CVE-2022-25883 semver | Input is cut to a fixed length and never becomes a search pattern. | `clip` in `src/guard.js` |
| CVE-2021-42574 Trojan Source | Hidden characters are labeled on the page, and a test looks for them in the source files. | `reveal` in `src/guard.js` |
| CVE-2026-45321 TanStack | Uses no packages to build or run. | `build.mjs` |
| CVE-2024-6387 regreSSHion | Every defense has a test, so a later change cannot quietly remove it. | `test/` |

## Build and test

You need Node.js 22 or later.

```sh
cd website
node build.mjs     # writes ../docs/index.html
node --test        # runs every test
```

The tests in `attack.test.mjs` use a real browser. Without Playwright they are skipped. To
install it once:

```sh
npm install --no-save playwright
npx playwright install chromium
```

Edit the files in `src/`, never `docs/index.html`. The content policy holds the fingerprint of
the exact script and style, so an edited copy stops working until it is rebuilt.

## What it does not protect against

- An infected device, or a browser extension the visitor installed.
- Its host. The host sets its own headers and can add its own code. The policy is in a `<meta>`
  tag, which cannot stop other sites from framing the page. That needs a `frame-ancestors`
  header from the host.
- Every way out. A content policy cannot stop injected code or a `refresh` tag from sending the
  visitor to another address.
- `script-src` includes `'self'`, because claude.ai loads its comment tool from the page's own
  address. On a host where other people can upload files to the same address, remove it.

## Data

`src/cves.json` was made on December 24, 2026 from the official CVE records and from CISA's list
of exploited vulnerabilities, version 2026.12.23. The tests recompute every CVSS 3.1 score from
its vector. To add a flaw, add an entry in the same form, rebuild and run the tests.

The typeface is [Geist](https://github.com/vercel/geist-font), used under the SIL Open Font
License in `src/geist-LICENSE.txt`.
