## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Related Issue

Closes #

## Security & Quality Checklist

- [ ] Strictly non-destructive (zero exploitation payloads, read-only HTTP methods preserved)
- [ ] Bug Bounty / VDP Passive-Only Lock honored (active checks remain in Domain 9 only)
- [ ] Zero raw secret storage (sensitive evidence passes through `scoring/redactor.py`)
- [ ] Zero-XSS & Strict CSP preserved (`0 innerHTML`, `0 inline style=` in `static/`)
- [ ] Positive & negative automated tests added/updated under `tests/`
- [ ] `pytest -v tests/` and `node --check backend/src/vulnsc4nn315/static/app.js` pass locally
