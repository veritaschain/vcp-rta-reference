# Verifier test dependencies: pins moved on 7 December 2026

`requirements-verifier-test.txt` on `main` now pins `pytest==9.0.3` and
`cryptography==50.0.2`. `asn1crypto==1.5.1` is unchanged. No verifier code,
test, evidence file or recorded result changes.

## What changed

| Package | Before | After |
| --- | --- | --- |
| `pytest` | 9.0.2 | 9.0.3 |
| `cryptography` | 46.0.4 | 50.0.2 |
| `asn1crypto` | 1.5.1 | 1.5.1 |

The two install commands in `tools/verifier/SUPPLEMENTAL.md` carry the same
versions.

## Why

The Python Package Index lists advisories for the two earlier releases
(retrieved 7 December 2026):

- `cryptography` 46.0.4, seven advisories: GHSA-r6ph-v2qm-q3c2
  (CVE-2026-26007), GHSA-m959-cc7f-wv43 (CVE-2026-34073), GHSA-p423-j2cm-9vmq
  (CVE-2026-39892), GHSA-537c-gmf6-5ccf, GHSA-m2h6-j472-rp4c (CVE-2026-69248),
  GHSA-g6cj-pr64-35w5 (CVE-2026-69247) and GHSA-jwv3-5hgf-82ww
  (CVE-2026-69249). Source: <https://pypi.org/pypi/cryptography/46.0.4/json>
- `pytest` 9.0.2, one advisory: GHSA-6w46-j5rx-g56g (CVE-2025-71176), fixed in
  9.0.3. Source: <https://pypi.org/pypi/pytest/9.0.2/json>

On the same date it lists none for `cryptography` 50.0.2, `pytest` 9.0.3 or
`asn1crypto` 1.5.1.

The two regression workflows and the install commands in the README and the
guides read this file, so each run installed the earlier releases.

`cryptography` 50.0.2 is the release pinned in `vap-spec`, `vcp-spec` and
`vcp-site`. `pytest` 9.0.3 is the first release without the advisory. Whether
any of the advisories could be reached through the verifier or its tests was
not analysed.

## What does not change: the 26 October checkpoint

The checkpoint is commit `cc695fe1698250878fbbc5f0c5461591ac8e0954`. Its recipe
clones that commit and installs that commit's copy of this file (SHA-256
`c89cf42722eb2055dfc170aadee794ebe9751e5ef7ef3b99e8088df379100a23`), with
`pytest` 9.0.2 and `cryptography` 46.0.4. The checkpoint documents, the
reference JSON, the recorded results under `docs/reproduction-results/` and
the statements in the guides about what was first tested are not edited.

Anyone who runs the checkpoint recipe therefore installs the earlier
releases. Run it in a disposable environment, as the guide asks.

Before this change all 29 entries of the checkpoint's input manifest were
byte-equal on `main`. From this change on, one entry differs: this file.

## Checks

Local and first-party, 7 December 2026, with Python 3.13.18, the OpenSSL
3.0.13 command line and Linux:

- `python tools/verifier/run_regression.py`: passed. 809 cases in 13 modules,
  the same count per module as the checkpoint reference. No problem reported;
  the inputs were unchanged during the run.
- `python -m pytest -q tests/test_historical_evidence.py`: 15 passed.
- `python tools/verifier/inspect_historical_pack.py --compare-reference-key`:
  exit 2, evidence verdict `INDETERMINATE`, execution completed. This is the
  expected result.

Not run locally: Python 3.11 and 3.13.5, which the CI matrix covers, and the
checkpoint recipe workflow, which this change does not trigger. No run with
the earlier pins was made for comparison.

## Limits

First-party and AI-assisted. Not an independent review, a conformance claim
or a security assessment of the verifier.
