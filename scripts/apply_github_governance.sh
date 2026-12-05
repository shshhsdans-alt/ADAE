#!/usr/bin/env bash
set -euo pipefail

# Apply only after this hardening PR is merged to main. Requires gh authenticated
# as a repository administrator. No token is read from files or command arguments.
repo="shshhsdans-alt/ADAE"

if ! command -v gh >/dev/null 2>&1; then
  echo "GitHub CLI (gh) is required" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi
if [[ "$(git branch --show-current)" != "main" ]]; then
  echo "Run this script from an up-to-date main checkout after the hardening PR is merged" >&2
  exit 1
fi
if [[ -n "$(git status --porcelain)" ]]; then
  echo "Refusing to apply repository settings from a dirty worktree" >&2
  exit 1
fi
git fetch origin main --quiet
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
  echo "Refresh main so it exactly matches origin/main before applying settings" >&2
  exit 1
fi
gh auth status >/dev/null
is_admin="$(gh api "repos/${repo}" --jq '.permissions.admin // false')"
if [[ "$is_admin" != "true" ]]; then
  echo "The authenticated GitHub account needs repository admin access" >&2
  exit 1
fi

apply_ruleset() {
  local file="$1" name="$2" legacy_name="${3:-}" ids
  ids="$(gh api "repos/${repo}/rulesets?per_page=100" --jq ".[] | select(.name == \"${name}\" or .name == \"${legacy_name}\") | .id" | head -n1)"
  if [[ -n "$ids" ]]; then
    gh api --method PUT "repos/${repo}/rulesets/${ids}" --input "$file" >/dev/null
    echo "Updated ruleset: ${name} (${ids})"
  else
    gh api --method POST "repos/${repo}/rulesets" --input "$file" >/dev/null
    echo "Created ruleset: ${name}"
  fi
}

# Replace the existing active legacy ruleset (ADAEe) rather than leaving its
# integration bypass actors active alongside the new policy.
apply_ruleset .github/rulesets/main-branch.json "ADAE Main Governance" "ADAEe"
apply_ruleset .github/rulesets/release-tags.json "ADAE Release Tags"
gh api --method PATCH "repos/${repo}" -F web_commit_signoff_required=true >/dev/null
gh api --method PUT "repos/${repo}/immutable-releases" >/dev/null

# Read-after-write verification. Fail closed if any protection did not stick.
gh api "repos/${repo}" --jq 'if .web_commit_signoff_required == true then "Web commit sign-off: enabled" else error("Web commit sign-off did not enable") end'
gh api "repos/${repo}/immutable-releases" --jq 'if .enabled == true then "Immutable releases: enabled" else error("Immutable releases did not enable") end'
rulesets="$(gh api "repos/${repo}/rulesets?per_page=100")"
jq -e '.[] | select(.name == "ADAE Main Governance" and .enforcement == "active" and (.bypass_actors | length == 0) and any(.rules[]; .type == "pull_request" and .parameters.required_approving_review_count == 1 and .parameters.require_last_push_approval == true) and any(.rules[]; .type == "commit_message_pattern" and (.parameters.pattern | contains("Signed-off-by"))) and any(.rules[]; .type == "required_status_checks" and .parameters.strict_required_status_checks_policy == true))' <<<"$rulesets" >/dev/null
jq -e '.[] | select(.name == "ADAE Release Tags" and .enforcement == "active" and (.bypass_actors | length == 0) and any(.rules[]; .type == "update") and any(.rules[]; .type == "deletion"))' <<<"$rulesets" >/dev/null
echo "Verified: independent-review/DCO branch policy and immutable version-tag policy are active with no bypass actors"
