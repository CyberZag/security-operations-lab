# Phishing indicator tool

`seclab-phish` reads an `.eml` file and writes a JSON report plus a text report. It uses the Python standard library. It does not fetch URLs unless I pass `--enrich` and I have set an API key.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
seclab-phish samples/email/benign.eml --json /tmp/benign.json --text /tmp/benign.txt
```

The text report defangs URLs so a pasted report is harder to click by accident. The JSON keeps the original strings, because a downstream rule needs the real value. `--no-defang` turns defanging off for the text file.

Watched domains:

```bash
seclab-phish message.eml --watch-domain lab.example --watch-domain northpier.example
```

`--fail-over 49` exits 2 when the score is 50 or higher. I use that in a lab pipeline. I do not use it as an automatic delete.

## Enrichment

Off by default. With `--enrich`:

- `VT_API_KEY` or `PHISH_VT_API_KEY` enables a VirusTotal URL lookup (existing report, not a rescan I have to interpret as a fresh detonation).
- `URLSCAN_API_KEY` enables an urlscan search of existing results. The tool does not ask urlscan to fetch the URL.

Reserved names are not sent. That includes RFC 1918, RFC 5737 documentation addresses, and RFC 2606 names such as `lab.example`. The synthetic lure points at `203.0.113.50`, so enrichment skips it even if a key is set. Keys come from the environment. They do not go in the command line, and they do not go in the report. The tests check that a fake key is scrubbed from an error string.

I only enrich a URL I am allowed to submit to that service. Their terms apply. A lab sample is fine. A message that contains someone else's private link is not something I upload so I can see a score.

## Report shape

`schema_version` is 1. The notice says the report is a heuristic, not a verdict. Findings have `id`, `weight`, `summary`, and `detail`. Lookups have `status` of `not_requested`, `skipped`, `completed`, or a per-URL error.

If I ingest the JSON in the lab SIEM, the Sigma rules `rules/sigma/email_auth_failure.yml` and `rules/sigma/email_high_band.yml` match that shape. They do not match a vendor's mail log unless I normalize it.

## Samples

| File | What it is for |
| --- | --- |
| `samples/email/benign.eml` | Aligned identity, SPF/DKIM/DMARC pass, one internal URL. The test expects the low band and a score of 0. |
| `samples/email/lookalike.eml` | Punycode confusable of `lab.example` with authentication pass. The test expects the medium band. |
| `samples/email/credential-lure.eml` | Failures, a mismatched reply path, a raw-IP link, a mismatched href, and a double extension. The test expects the high band and a capped score. |

All three say `SYNTHETIC LAB SAMPLE` in the subject and state that they were not sent. I do not replace those files with a real phish and then commit it.

## Tests

`pytest` covers parsing, scoring, defanging, the decision not to call out for documentation addresses, and key scrubbing. The tests are the contract. A change to a weight that moves a sample into a different band should change the test on purpose, not by surprise.

### Evidence slot: `phish-report-01`

Capture: a report you produced from a mailbox you control, or a note that you have only run the synthetic samples so far. Do not commit the mailbox export.

Save as: `evidence/phish-report-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
