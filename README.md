# sarif-upload-check

Check selected SARIF properties for GitHub code scanning uploads offline.

[![Checks](https://github.com/bde-labs/sarif-upload-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/sarif-upload-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

This is an engineering demo using synthetic files. It is not a SARIF validator or a security scanner. It does not predict GitHub's server behavior beyond the cited documentation. It checks selected properties offline with the Python standard library.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own SARIF file
uvx --from git+https://github.com/bde-labs/sarif-upload-check sarif-upload-check path/to/results.sarif.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/sarif-upload-check
sarif-upload-check path/to/results.sarif.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/sarif-upload-check.git && cd sarif-upload-check
python3 -B -m sarif_upload_check samples/valid.json
```

The bundled sample exits 0. Warnings alone do not fail the check. It prints:

```
samples/valid.json:/runs/0/tool/driver/rules/0/shortDescription/text github-required warning: missing rules[].shortDescription.text: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example
samples/valid.json:/runs/0/tool/driver/rules/0/fullDescription/text github-required warning: missing rules[].fullDescription.text: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example
samples/valid.json:/runs/0/tool/driver/rules/0/help/text github-required warning: missing rules[].help.text: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example
samples/valid.json:/runs/0/results/0/locations/0/physicalLocation/region/endLine github-required warning: missing region.endLine: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example
samples/valid.json: 0 errors, 4 warnings, 0 info
```

## Run

```sh
python3 -B -m sarif_upload_check [--json] [--mb 10000000|10485760] [--source-root URI] FILE...
```

Errors exit 1; warnings and informational findings alone exit 0. Input and command errors exit 2. The default `--mb 10485760` warns between 10,000,000 and 10,485,760 compressed bytes because the documentation does not define MB. Choose `--mb 10000000` to treat the smaller threshold as an error.

`spec-shape` covers selected OASIS text and schema rules. `github-required` compares the GitHub Supported properties table with the minimum example. `limits` distinguishes rejection from truncation. The 25,000 rules limit counts `tool.driver.rules` and every `tool.extensions[].rules` in a run together, and rule name, description and tag limits apply to extension rules too. `paths-and-ids` checks documented upload and action rules. Findings use JSON Pointers. Run `bash check` for tests and sample checks.

References:

- [OASIS SARIF 2.1.0 Errata 01](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)
- [GitHub Docs: SARIF support for code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

## Contributing

Bug reports, sanitized SARIF fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/sarif-upload-check/issues) or start a [discussion](https://github.com/bde-labs/sarif-upload-check/discussions). Run `bash check` from the repository root to verify all tests offline.
