# Vibe-check

A small LLM-driven VAPT loop: map an **authorized** web target's pages and forms, scan it
with [nuclei](https://github.com/projectdiscovery/nuclei), and write a markdown report.
Runs on local Ollama or any OpenAI-compatible API.

It automates the L1 "run the scanner, triage, write it up" job. It does not find
every vulnerability, and it does not test logins, business logic or exploit chains.

## Setup (Kali Linux)

```bash
sudo apt update && sudo apt install -y nuclei katana python3-venv
nuclei -update-templates
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
cp scope.txt.example scope.txt   # your private target list (gitignored, never committed)
```

Run `nuclei -update-templates` as your normal user, not with sudo: templates are
stored per user.

On Windows, use `.venv\Scripts\python` in place of `.venv/bin/python`, and get
nuclei from its [releases page](https://github.com/projectdiscovery/nuclei/releases).

## Choose a model

Quickest: the setup wizard lists the profiles, saves your choice and API key to `.env`,
and tests the connection.

```bash
.venv/bin/python vapt.py setup
```

Or edit `.env` by hand. The profiles:

| Profile | Model | Needs |
|---|---|---|
| `local` (default) | `vibe-check` on Ollama | Ollama, see below |
| `claude` | `claude-sonnet-5-6` | `ANTHROPIC_API_KEY` in `.env` |
| `openai` | `gpt-6.2-sol` | `OPENAI_API_KEY` in `.env` |
| `sarvam` | `sarvam-105b` | `SARVAM_API_KEY` in `.env` |

```bash
.venv/bin/python vapt.py http://localhost:8080 -m                         # menu
.venv/bin/python vapt.py http://localhost:8080 -m claude                  # a profile
.venv/bin/python vapt.py http://localhost:8080 -m claude:claude-opus-5-6  # another model
.venv/bin/python vapt.py http://localhost:8080 --active                    # also fuzz inputs
```

Set `VAPT_MODEL` in `.env` to change the default. To add a provider, add an entry to
`models.json`: any API that follows OpenAI's chat completions format and supports tool
calling should work. Keys go in `.env`, never in `models.json`.

Cloud profiles send the target's address and the scan findings to that provider. Check
that your client allows it.

**Local model:** install [Ollama](https://ollama.com/download/linux), then run
`ollama create vibe-check -f Modelfile`. This needs about 5 GB of free memory. A virtual
machine usually can't use your graphics card, so a cloud profile is faster there.

## Run

Add the host to `scope.txt`, then:

```bash
.venv/bin/python vapt.py http://localhost:8080
```

The report goes to `reports/`. The exit code is non-zero if the scan did not finish.

## How the agent tests

The model is given the recon site map (pages, forms, inputs, endpoints) and drives the
tools; the code decides what each tool is allowed to do. It can:

- `probe` / `http_request` — read a URL (GET only, no redirects, in scope).
- `scan` — run nuclei.
- `check_reflection` — **only with `--active`**: inject a unique marker into each query
  parameter and report which reflect it **unescaped**. The verdict is decided in code, not
  by the model, and confirmed points get their own "Confirmed injection points" table in
  the report.

Every tool call goes through `scope.safe_target()`, so the model can never reach a host
that isn't in `scope.txt`.

## Recon

Before the scan, recon reads up to 100 pages in up to 2 minutes, and the report lists the
pages, forms and inputs it found. Test those inputs by hand: the scan doesn't.

- It stays on the exact address you gave, port included. It never follows a link elsewhere.
- It only reads pages. It never submits a form, and it lists links such as "log out" or
  "delete" without opening them.
- With [katana](https://github.com/projectdiscovery/katana) installed (`apt install katana`),
  recon also crawls with it and parses the site's JavaScript for endpoints, no browser needed,
  so single-page apps map better. The report lists those endpoints with their method.
- Without katana it falls back to listing addresses found in the scripts.
- By default no page is rendered, so forms a script draws at runtime are missed. Add
  `--headless` to render pages in a browser (see below).

## Active fuzzing (--active)

Off by default. The normal scan only reads; with `--active`, after recon and the normal
scan the tool also runs nuclei's own fuzzing templates against the inputs recon found,
which **sends test payloads** (for example reflected-XSS and injection probes).

- Only use it on a target you are authorized to test.
- It stays on the one host you gave, pinned with nuclei's `-fuzz-scope`, and still skips
  anything nuclei tags `dos` or `intrusive`.
- Its findings are marked **active test, verify by hand** and are not re-checked.

```bash
.venv/bin/python vapt.py http://localhost:8080 --active
```

## Headless recon (--headless)

Off by default. With `--headless`, katana renders each page in Chrome/Chromium during recon
and runs the page's own JavaScript, so single-page-app routes and forms drawn at runtime show
up in the site map.

- Needs katana **and** a browser: `sudo apt install katana chromium`. If katana isn't there,
  the flag is ignored and recon maps the site without it.
- It runs the target's JavaScript and lets the browser click and navigate, so it is only
  best-effort read-only. Use it only on a target you are authorized to test.
- It starts Chrome with `--no-sandbox` (so it runs as root on Kali) and is slower than the
  default crawl.

```bash
.venv/bin/python vapt.py http://localhost:8080 --headless
```

## Re-check

After a scan, each finding's template runs again on the site and in a made-up folder.
The report shows the result:

| Label | Meaning |
|---|---|
| reproduced | Found again. Not proof that it can be exploited |
| likely false alarm | The same check also "finds" files in a folder that doesn't exist |
| not repeated | The second run didn't find it |
| not checked | The second run didn't finish, or you stopped the scan |

Every finding stays in the table. Those marked *likely false alarm* or *not repeated* are
kept from the AI, so its analysis can't present them as real. Check everything except
*reproduced* by hand.

## OWASP Top 10

The report has one row for each category of the
[OWASP Top 10:2025](https://top10.owasp.org/2025/): how much the scan checks, what it
found, and what still needs a person.

- **partly** or **barely** is the most a scan without a login can do. No category is ever
  marked as passed.
- **not finished** means the scan was stopped or couldn't reach the site reliably.
- **doubtful** findings are those the re-check cast doubt on.

Findings are placed by OWASP's own CWE lists. nuclei's tags are used when a check has no CWE,
and to keep leaked files and missing headers out of "Insecure Design".
The lists are in `owasp.py`.

## Safety

- Only hosts in `scope.txt` (and their subdomains, on any port) can be targeted.
  The check is in code, on every tool call, not in the prompt.
- Redirects are not followed, and `dos` and `intrusive` templates are excluded.
- Out-of-band checks are off (`-ni`), so no target data goes to third-party
  callback servers. The cost is that blind SSRF/RCE bugs are missed.
- The findings table comes straight from nuclei. Only the analysis is AI-written.

Check the scope boundary after any change to `scope.py`:

```bash
python3 test_scope.py
```

Check that recon still can't leave the site after any change to `recon.py`:

```bash
python3 test_recon.py
```

Check that failed scans and false alarms are still caught after any change to `vapt.py`:

```bash
python3 test_vapt.py
```
