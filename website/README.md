# Maison CVE

A one-page website that teaches cybersecurity through 33 real vulnerabilities, as a walk through
a Belle Époque house: a roulette table where every number is a flaw, a red salon where the page
is attacked, a deck of medieval playing cards, an armory and a strongroom. The page is hardened
against the methods those flaws used, and it attacks itself in the visitor's browser to show that
the defenses work.

The finished page is [`docs/index.html`](../docs/index.html): one file, no server, no packages.

## How each defense was chosen

| Learned from | What this site does | Where |
| --- | --- | --- |
| CVE-2020-11023 jQuery, CVE-2024-47875 DOMPurify | Never parses HTML. Elements are built from short lists of allowed tags and attributes, and Trusted Types make the browser refuse anything else. | `el`, `draw` in `src/guard.js`, policy in `build.mjs` |
| CVE-2021-44228 Log4Shell | Text can never run as code. | policy in `build.mjs` |
| CVE-2026-132224 Optimizely, CVE-2024-38526 polyfill.io | Loads no outside files. Only the script with the exact fingerprint in the policy runs. | policy in `build.mjs` |
| CVE-2024-34102 CosmicSting, CVE-2025-4123 Grafana | Requests and forms cannot be sent anywhere, and only pictures stored inside the page are shown. Other ways out remain, see below. | policy in `build.mjs` |
| CVE-2026-34621 Acrobat Reader, CVE-2019-10744 lodash | Reads saved data one expected field at a time and never merges it. | `readSaved` in `src/guard.js` |
| CVE-2025-55182 React2Shell | Outside text never picks a property. Lookups accept only a well-formed CVE number that is in the list. | `makeLibrary` in `src/guard.js` |
| CVE-2021-23648 sanitize-url | Links must use https and go to a listed site. One that is too long is refused, never shortened. | `safeLink` in `src/guard.js` |
| CVE-2022-25883 semver | Input has a fixed greatest length and never becomes a search pattern. | `clip`, `fits` in `src/guard.js` |
| CVE-2021-42574 Trojan Source | Hidden characters are labeled on the page. A test allows only plain ASCII and ’ in the source files. | `reveal` in `src/guard.js` |
| CVE-2024-31497 PuTTY | The wheel draws from the browser's cryptographic random numbers, and draws again when a number would favor some pockets. | `fairPick` in `src/guard.js` |
| CVE-2026-45321 TanStack | Uses no packages to build or run. | `build.mjs` |
| CVE-2024-6387 regreSSHion | Tests check each defense in this table, so that a later change cannot quietly remove one. | `test/` |

## Build and test

You need Node.js 22 or later.

```sh
cd website
node build.mjs     # writes ../docs/index.html
node --test        # runs every test
```

The tests in `attack.test.mjs` use a real browser. Without Playwright they are skipped, and most
of the page goes unchecked. Nothing runs the tests for you, so run them before you publish a
change. To install Playwright once:

```sh
npm install --no-save playwright
npx playwright install chromium
```

Edit the files in `src/`, never `docs/index.html`. The content policy holds the fingerprints
of the exact script and style sheets, so an edited copy stops working until it is rebuilt.

## What it does not protect against

- An infected device, or a browser extension the visitor installed.
- Its host. The host sets its own headers and can add its own code.
- Everything that HTML or code could do if it ever got in. The policy keeps injected HTML from
  running code, but not from covering the page, opening another address or downloading a file.
  Code could still reach a server over WebRTC, and tags such as `preconnect` can contact one.
- Framing by other sites, because the policy is in a `<meta>` tag.
- Other pages on the same address. Browsers let them change this page, whatever the policy says,
  so do not host it on an address you share with people you do not trust. `script-src` also
  includes `'self'`, because claude.ai loads its comment tool from the page's own address.

If your host lets you send headers, send this one too. It works alongside the policy in the page,
and stops framing and downloads:

```
Content-Security-Policy: frame-ancestors 'none'; sandbox allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox
```

## Data

`src/cves.json` was made on December 24, 2026 from the official CVE records and from CISA's list
of exploited vulnerabilities, version 2026.12.23. Two scores (lodash and Trojan Source) come from
the US National Vulnerability Database. The tests recompute every CVSS 3.1 score from
its vector.

To add a flaw, add an entry in the same form, give its number a place in `RING` in `src/app.js`,
rebuild and run the tests. Each of the four suits has cards for 13 flaws.

## Pictures and typefaces

The build stores everything in `src/art/` and `src/fonts/` inside the page. All the works are in
The Metropolitan Museum of Art, New York, which releases the pictures of them under
[CC0](https://www.metmuseum.org/policies/image-resources).

| Files | Work | What was changed |
| --- | --- | --- |
| `salon`, `frieze`, `panel` | [Boiserie from the Hôtel de Varengeville](https://www.metmuseum.org/art/collection/search/202996), about 1736–52, with later additions | Cropped. The frieze and one panel were evened out and made to repeat |
| `roulette` | Georges Goursat (Sem), [La Roulette in the Casino](https://www.metmuseum.org/art/collection/search/393306), about 1910 | Cropped |
| `fortune` | Georges de La Tour, [The Fortune-Teller](https://www.metmuseum.org/art/collection/search/436838), probably 1630s | Edges trimmed |
| `hazard` | Thomas Rowlandson, [A Gaming Table at Devonshire House](https://www.metmuseum.org/art/collection/search/358676), 1791 | Edges trimmed |
| `deck` | [The Cloisters Playing Cards](https://www.metmuseum.org/art/collection/search/475513), about 1475–80 | Cards cut out and put in one picture, 13 columns and 4 rows |
| `troy` | Master of the Aeneid, [The Trojans Defend Their City](https://www.metmuseum.org/art/collection/search/195294), about 1530–35 | Cropped |
| `armour` | [Armor of Henry II, King of France](https://www.metmuseum.org/art/collection/search/24671), about 1555 | Cut out |
| `lock` | [Door lock and key](https://www.metmuseum.org/art/collection/search/205435), about 1770 | Cut out |
| `frame` | [Ogee frame](https://www.metmuseum.org/art/collection/search/460398), about 1700–20 | Cut out, colors toned down |
| `damask` | [Furnishing damask](https://www.metmuseum.org/art/collection/search/236194), early 1700s | Made to repeat, tinted red |
| `catalog` | Details of the works above | Nine squares in a row |

The typefaces are [Bodoni Moda](https://github.com/indestructible-type/Bodoni),
[Spectral](https://github.com/productiontype/Spectral) and
[Pinyon Script](https://github.com/SorkinType/Pinyon), cut down to the letters the page needs. They
are used under the SIL Open Font License, a copy of which is next to each in `src/fonts/`.
