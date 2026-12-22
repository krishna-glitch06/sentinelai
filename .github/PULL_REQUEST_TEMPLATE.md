## Summary

<!-- What does this pull request change, and why? Link related issues with "Closes #123". -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Detection / ML improvement
- [ ] Frontend / UX improvement
- [ ] Documentation
- [ ] Refactor / maintenance

## How has this been tested?

<!-- Describe the tests or manual checks you ran. -->

```text
Backend:  uv run ruff check .   |   uv run pytest -q
Frontend: npm run typecheck     |   npm run test   |   npm run build
```

## Checklist

- [ ] The change follows the conventions in [CONTRIBUTING.md](../CONTRIBUTING.md).
- [ ] I used synthetic data only (documentation IP ranges / reserved domains) — no real telemetry, secrets, credentials or live malware indicators.
- [ ] Backend changes include or update tests, and `ruff` + `pytest` pass.
- [ ] Frontend changes pass `typecheck`, `test` and `build`.
- [ ] Feature-vector or model-contract changes are noted with a rationale and retraining impact.
- [ ] Documentation (README / docs / CHANGELOG) is updated where relevant.
