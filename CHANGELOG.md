# Changelog

All notable changes to PhishScan. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [1.1.1] - 2026-12-15

### Fixed

- The AI analysis failed with only "HTTP Error 400: Bad Request". Errors
  now include what the AI service said was wrong. PhishScan no longer
  picks an embedding-only Ollama model (such as `nomic-embed-text` or
  `embeddinggemma`) as the default, since those can't write text, and a
  model that rejects `think: false` is asked again without it. Claude API
  errors also show the API's message.
- When DNS answers with a private, loopback or sinkhole address (for
  example `::1`), which is what a network or internet provider does when
  it blocks a site, step 4 says the answer looks blocked, and steps 5 (IP
  owner) and 7 (certificate) are skipped. Before, step 5 named the
  provider's block-page server as if it ran the site.
- Domain age is rounded down and shown in years and months: a domain
  registered on 2016-04-14 is "10 years and 8 months" old on 2026-12-15,
  not "11 years". A domain registered within the last day says "less
  than a day ago" instead of "0 days ago".

## [1.1.0] - 2026-12-15

### Added

- `phishscan doctor`: checks the model, the data, the internet connection,
  your API keys and Ollama, and says how to fix what's missing.
- `--json` prints the results as JSON for scripts; checking several links
  ends with a one-line-per-link summary; a progress line shows which link
  is being checked; a mistyped command gets a suggestion.
- The Linux/macOS installer checks your computer first (system, Python,
  disk space, an older install, Ollama), shows 8 numbered steps with the
  long output in `install.log`, and offers to install Ollama and download
  a model (`--with-ollama`, `--no-ollama`, `--ollama-model NAME`).
- `phishscan config get NAME`.

### Changed

- On Linux and macOS PhishScan now lives in `~/.phishscan`. An install in
  `~/PhishScan` is moved there automatically, with its data, reports and
  settings. The cloned folder can be deleted after installing.
- Clearer `phishscan help`, grouped into commands and options.
- `phishscan models` suggests `phishscan config set` to change defaults.
- When a check decides the verdict, a label (`Trusted site`, `Established
  site`, `Imitates a famous site`, `On a phishing list`) is shown instead
  of a fixed percentage, in the terminal, on the website and in reports.
  The JSON report has it in `label`, with `confidence` set to `null`.

### Fixed

- The `.env` file with your API keys is made readable by you only on every
  install; a file moved from an older install kept its old permissions.

## [1.0.0] - 2026-12-15

The first stable release.

### Added

- **Seven step-by-step checks** for every URL, without opening the page:
  HTTP or HTTPS, famous site or lookalike, phishing lists, DNS, IP owner
  (RDAP), domain age (RDAP) and the HTTPS certificate. `--offline` skips
  the online ones.
- **Google Safe Browsing** in the phishing-list check, with your own free
  API key.
- **Lookalike detection** for imitations of famous sites: typos
  (`ydoutube.com`), look-alike characters (`amaz0n.com`, `rnicrosoft.com`),
  other endings (`youtube.xyz`) and brand names inside other domains.
- **Trusted and established sites**: the ~1,000 most popular sites, and
  known sites that are years old with a valid certificate, are Legitimate
  unless a check finds a problem, so real pages such as
  `github.com/login` or `docs.djangoproject.com/...` are no longer flagged.
- **Shared hosting and redirects are never vouched for**: subdomains of
  services where anyone can publish (from the Public Suffix List and the
  training data: `duckdns.org`, `pages.dev`, shorteners...) and links that
  redirect to another address are judged on their own.
- **AI explanation** (Ollama on your computer, or Claude) that walks
  through every check, explains HTTP vs HTTPS, and ends with a verdict,
  the reasons and what to do. Streams live in the terminal and on the
  website.
- **PDF and JSON reports** for every scan.
- **Settings in one `.env` file** in the install folder, editable with
  `phishscan config`, on the website's Settings page, or in any editor.
- **Installers for Windows, Linux and macOS** with one `phishscan`
  command, `phishscan uninstall`, and safe updates that keep your data.
- **GitHub Actions**: tests on Windows, Linux and macOS, installer tests,
  a full download-train-scan run, and automatic releases from tags.
- `phishscan --version` shows the model and how it was trained.

### Changed

- **New model**: HistGradientBoosting instead of RandomForest, trained on
  newer data (PhiUSIIL 2024, currently active phishing links, today's top
  sites, and real pages of popular sites). On websites it has never seen
  it catches 88.7% of currently active phishing (the old model: 68%),
  with 92.0% accuracy.
- The model file is ~3 MB instead of 369 MB, and `models/model.json`
  records how it was made. A model from another scikit-learn version gives
  a clear "run `phishscan train`" message instead of a crash.
- The model is evaluated on a test set **split by domain**, so its numbers
  are for websites it has never seen.
- The website only answers requests for 127.0.0.1 / localhost and refuses
  form posts from other websites.

### Fixed

- Real pages with paths (`docs.djangoproject.com/en/5.0/...`) were flagged
  as phishing because the public datasets' legitimate URLs are mostly bare
  homepages.
- Windows Smart App Control blocks now give a short explanation instead
  of a traceback.
- The HTTPS certificate check uses the operating system's verifier (like
  a browser), so valid sites such as `docs.djangoproject.com` are no
  longer reported as having an invalid certificate; a server that doesn't
  answer is reported as "not checked", not as "no HTTPS".
- Domains whose registry has no RDAP service (`.de`, `.eg`...) are no
  longer reported as "not registered".
- Domains under public suffixes such as `kiev.ua` or `qc.ca` are split
  correctly (Public Suffix List).

## [0.1.0] - 2026-10-24

- First version: a RandomForest on lexical URL features with a Flask page.

[1.1.1]: https://github.com/CaesarMoatasem/phishscan/releases/tag/v1.1.1
[1.1.0]: https://github.com/CaesarMoatasem/phishscan/releases/tag/v1.1.0
[1.0.0]: https://github.com/CaesarMoatasem/phishscan/releases/tag/v1.0.0
[0.1.0]: https://github.com/CaesarMoatasem/phishscan/tree/1c896ce5413f6bb881bd1c9a4de63c1ba60c45d9
