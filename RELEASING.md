# Releasing ADAE

Pushing a version tag starts the [GitHub Release workflow](.github/workflows/release.yml). It builds the wheel and source distribution, generates a CycloneDX SBOM, attests build provenance, signs the artifacts with Sigstore, and publishes them to [GitHub Releases](https://github.com/shshhsdans-alt/ADAE/releases). PyPI publishing is disabled.

## One-time repository controls

After the governance hardening pull request is merged, run `scripts/apply_github_governance.sh` from a clean, up-to-date `main` checkout while authenticated with GitHub CLI as a repository administrator. The script configures the main-branch ruleset, independent review and CI requirements, DCO enforcement, protected version tags, and GitHub immutable releases. It performs read-after-write checks and exits non-zero if any requested setting is not active.

The resulting branch ruleset requires one approval by someone other than the pull-request author, approval of the most recent push by someone else, resolved review threads, strict required checks, CodeQL results, and DCO sign-off trailers. It has no integration or user bypass actors. Add a second maintainer/team to `.github/CODEOWNERS` once formally designated; until then the independent-approval rule still applies without requiring the sole owner to approve their own changes.

GitHub immutable-release mode applies to releases created after it is enabled; it does not retroactively make existing releases immutable. See [GitHub's immutable release documentation](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes).

## Cut a release

1. Verify that the target commit is on `main` and that the required CI checks, CodeQL scans, Python dependency audit and Go vulnerability analysis have passed.
2. Configure a GPG or SSH signing key that GitHub recognizes for the account. Create an **annotated, cryptographically signed** tag that exactly matches the package version. For the 0.21.2 alpha candidate:

   ```bash
   git fetch origin main
   git tag -s v0.21.2a1 origin/main -m "ADAE 0.21.2 alpha 1"
   git push origin refs/tags/v0.21.2a1
   ```

   GitHub must report the tag object's signature as verified with reason `valid`. The release workflow rejects lightweight tags, unverified or invalid signatures, tags that do not point directly to the triggering commit, and commits that are not ancestors of `main`. Do not rewrite or delete a published version tag; issue a new version for corrections.

3. Confirm the Release workflow succeeds and that the wheel, sdist, SBOM, Sigstore bundles, and GitHub build-provenance attestations are attached to the release. Versions with an alpha, beta or release-candidate suffix publish as GitHub prereleases without replacing the latest stable release.
4. Verify the release assets before announcing the release.

## Verify a release

With GitHub CLI and the Python Sigstore CLI installed, download the assets into an empty directory and verify the wheel, source distribution and SBOM. Replace the tag with the release you intend to install.

```bash
set -e
repo=shshhsdans-alt/ADAE
tag=v0.21.1
gh release download "$tag" --repo "$repo" --pattern '*.whl' --pattern '*.tar.gz' \
  --pattern sbom.cdx.json --pattern '*.sigstore.json'

for file in *.whl *.tar.gz sbom.cdx.json; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag"
  python -m sigstore verify github "$file" --bundle "$file.sigstore.json" \
    --repository "$repo" --ref "refs/tags/$tag" \
    --cert-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
done
```

Install the verified wheel in a virtual environment with `python -m pip install ./*.whl`. For the production host, use the wheel's `host` extra and follow the [host configuration guide](docs/production-host-integration-v1.md).

## Future PyPI Trusted Publishing

Before adding PyPI publishing back to the workflow, configure the GitHub environment `pypi` for version tags, with a maintainer approval rule, and register a trusted publisher on PyPI. Use a pending publisher if the project has never been published.

| PyPI field | Value |
|---|---|
| Project name | `agent-delegation-attestation-ledger` |
| Owner | `shshhsdans-alt` |
| Repository name | `ADAE` |
| Workflow filename | `release.yml` |
| Environment name | `pypi` |

Use short-lived OIDC credentials when restoring the publishing job. Protect version tags from unintended updates and deletion using the repository tag ruleset.
