## Summary

<!-- What does this change do, and why? Link the issue it addresses. -->

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Protocol / schema change (wire format, version identifier, error codes)
- [ ] Database migration
- [ ] Documentation only
- [ ] CI / build / release

## Security checklist

- [ ] This PR does not disclose an unfixed vulnerability (those go through a private advisory; see `SECURITY.md`).
- [ ] Fail-closed behaviour is preserved: new error paths reject rather than allow.
- [ ] No secrets, keys, tokens, tenant data or real project identifiers are added (including in tests and docs).
- [ ] Any new `SECURITY DEFINER` SQL function pins `search_path = pg_catalog, pg_temp` and schema-qualifies every call.
- [ ] Wire-format changes update `docs/`, `schemas/` and the tests together, and bump the version identifier if not backward compatible.
- [ ] `docs/threat-model.md` is updated if this changes a trust boundary, an asset or a mitigation.

## Testing

- [ ] `ruff check src tests` passes
- [ ] `pytest` passes (and with `ADA_TEST_DATABASE_URL` for database changes)
- [ ] New behaviour has positive **and** negative tests

## Sign-off

- [ ] Every commit is signed off (`git commit -s`) under the [Developer Certificate of Origin](https://developercertificate.org/). See `CONTRIBUTING.md`.


## Contributor sign-off

- [ ] Every commit includes a `Signed-off-by` line (`git commit -s`).
- [ ] The final squash/rebase commit retains a DCO sign-off.
